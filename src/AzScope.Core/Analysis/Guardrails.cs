using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

public enum GuardrailStatus { Pass, Fail, NotApplicable }

/// <summary>A guardrail rule. Ids are stable, so a rule turned off stays off across snapshots.</summary>
public sealed record GuardrailRule(string Id, string Title, string Description);

/// <summary>One resource that breaks a rule. Evidence is null for a plain configuration fact (no route or NSG maths).</summary>
public sealed record GuardrailFailure(string Resource, string What, string Why, string? ResourceId, Evidence? Evidence = null);

/// <summary>A rule's result in one subscription: pass, fail with the failing resources, or n/a with the reason.</summary>
public sealed class GuardrailCell
{
    public string SubscriptionId { get; init; } = "";
    public string SubscriptionName { get; init; } = "";
    public GuardrailStatus Status { get; set; } = GuardrailStatus.NotApplicable;
    /// <summary>Why the rule doesn't apply here, or how many resources passed.</summary>
    public string Note { get; set; } = "";
    /// <summary>The Azure Policy behind the rule here (G19), or null when policy wasn't read.</summary>
    public string? Policy { get; set; }
    public List<GuardrailFailure> Failures { get; } = [];
}

public sealed class GuardrailResult
{
    public required GuardrailRule Rule { get; init; }
    /// <summary>False when the user turned the rule off. It is still evaluated, but the view and the export leave it out.</summary>
    public bool Enabled { get; init; } = true;
    public List<GuardrailCell> Cells { get; } = [];
    public bool Failing => Cells.Any(c => c.Status == GuardrailStatus.Fail);
}

public sealed class GuardrailReport
{
    public List<SubscriptionInfo> Subscriptions { get; } = [];
    public List<GuardrailResult> Results { get; } = [];
    public IEnumerable<GuardrailResult> Enabled => Results.Where(r => r.Enabled);
    public int FailureCount => Enabled.SelectMany(r => r.Cells).Sum(c => c.Failures.Count);
    public bool AnyFailing => Enabled.Any(r => r.Failing);

    /// <summary>"2 of 6 rules failing in 2 subscriptions · 4 failures", as the Guardrails header shows it.</summary>
    public string Summary
    {
        get
        {
            var on = Enabled.ToList();
            var failing = on.Count(r => r.Failing);
            var subs = on.SelectMany(r => r.Cells).Where(c => c.Status == GuardrailStatus.Fail).Select(c => c.SubscriptionId).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (on.Count == 0) return "All rules are turned off";
            if (failing == 0) return on.Count == 1 ? "The 1 rule turned on passes" : $"All {on.Count} rules pass";
            return $"{failing} of {on.Count} rules failing in {subs} subscription{(subs == 1 ? "" : "s")} · {FailureCount} failure{(FailureCount == 1 ? "" : "s")}";
        }
    }
}

/// <summary>
/// F3 Guardrails: landing-zone checks evaluated per subscription against the snapshot. Reads the snapshot only and
/// never calls Azure. Turning a rule off only hides it; nothing is changed anywhere.
/// </summary>
public sealed class GuardrailEvaluator(NetworkIndex index)
{
    public static readonly IReadOnlyList<GuardrailRule> Rules =
    [
        new("egress", "Spokes egress through the firewall", "Every spoke subnet sends 0.0.0.0/0 to the hub firewall or appliance"),
        new("mgmt", "No RDP or SSH open to the internet", "No NSG allows 3389 or 22 inbound from Internet or *"),
        new("nsg", "Every subnet has an NSG", "Gateway, firewall, Bastion and Route Server subnets are exempt"),
        new("onprem", "On-premises traffic is inspected", "Routes to on-premises prefixes go through the firewall or appliance"),
        new("pip", "Public IPs only on approved resources", "Firewall, gateways, NAT gateway, Application Gateway, Bastion and public load balancers"),
        new("dns", "Private DNS zones linked to the hub", "privatelink zones are linked to a hub VNet, so they resolve from the hub DNS"),
    ];

    private static readonly InternetEgress[] InspectedEgress =
        [InternetEgress.AzureFirewall, InternetEgress.ThirdPartyNva, InternetEgress.VirtualWanSecuredHub, InternetEgress.ExternalAppliance,
         InternetEgress.ForcedTunnelVpn, InternetEgress.ForcedTunnelExpressRoute, InternetEgress.Blocked, InternetEgress.NoOutbound];
    private static readonly InternetEgress[] DirectEgress =
        [InternetEgress.NativeInternet, InternetEgress.NatGateway, InternetEgress.InstancePublicIp, InternetEgress.LoadBalancerOutbound];
    private static readonly string[] ApprovedPipOwners =
        ["azureFirewalls", "virtualNetworkGateways", "natGateways", "applicationGateways", "bastionHosts", "virtualHubs", "loadBalancers"];

    private List<SubnetPaths>? _paths;

    /// <param name="paths">The snapshot's classified paths; worked out from the index when not given.</param>
    /// <param name="off">Ids of rules the user turned off.</param>
    public GuardrailReport Run(IReadOnlyCollection<SubnetPaths>? paths = null, IEnumerable<string>? off = null)
    {
        _paths = paths is { Count: > 0 } ? paths.ToList() : new PathClassifier(index).ClassifyAll();
        var disabled = new HashSet<string>(off ?? [], StringComparer.OrdinalIgnoreCase);
        var report = new GuardrailReport();
        report.Subscriptions.AddRange(index.Inventory.Subscriptions);
        foreach (var rule in Rules)
        {
            var result = new GuardrailResult { Rule = rule, Enabled = !disabled.Contains(rule.Id) };
            foreach (var sub in index.Inventory.Subscriptions)
            {
                var cell = new GuardrailCell { SubscriptionId = sub.Id, SubscriptionName = sub.Name };
                Evaluate(rule.Id, sub.Id, cell);
                cell.Status = cell.Failures.Count > 0 ? GuardrailStatus.Fail : cell.Status;
                cell.Policy = GuardrailPolicies.Describe(index.Inventory, rule.Id, sub.Id);
                result.Cells.Add(cell);
            }
            report.Results.Add(result);
        }
        return report;
    }

    private void Evaluate(string id, string sub, GuardrailCell cell)
    {
        switch (id)
        {
            case "egress": Egress(sub, cell); break;
            case "mgmt": Management(sub, cell); break;
            case "nsg": SubnetNsgs(sub, cell); break;
            case "onprem": OnPrem(sub, cell); break;
            case "pip": PublicIps(sub, cell); break;
            case "dns": Dns(sub, cell); break;
        }
    }

    // ----- rules -----

    private void Egress(string sub, GuardrailCell cell)
    {
        var spokes = SpokePaths(sub).ToList();
        if (!HubInScope() && !spokes.Any(p => p.Internet == InternetEgress.ExternalAppliance)) { NotApplicable(cell, NoHub); return; }
        if (spokes.Count == 0) { NotApplicable(cell, "No spoke subnets"); return; }
        foreach (var p in spokes.Where(p => DirectEgress.Contains(p.Internet)))
            cell.Failures.Add(new(p.SubnetName, p.InternetPath.Summary, p.Internet == InternetEgress.InstancePublicIp
                ? "VMs reach the internet from their own public IPs, so the firewall doesn't inspect or log it."
                : "Internet traffic is not inspected or logged by the firewall.", p.SubnetId, p.Verified ? Evidence.Confirmed : Evidence.Inferred));
        Passed(cell, spokes.Count(p => InspectedEgress.Contains(p.Internet)), "spoke subnet");
        if (spokes.Any(p => p.Internet == InternetEgress.ExternalAppliance)) cell.Note += OutsideNote;
    }

    private void Management(string sub, GuardrailCell cell)
    {
        var nsgs = index.Inventory.NetworkSecurityGroups.Where(n => InSub(n.Id, sub)).ToList();
        if (nsgs.Count == 0) { NotApplicable(cell, "No NSGs"); return; }
        foreach (var nsg in nsgs)
            foreach (var r in nsg.Rules.Where(r => r.Direction == "Inbound" && r.Access == "Allow" && r.Protocol is "*" or "Tcp" or "TCP"
                         && r.SourceAddressPrefixes.Any(IsAnySource)))
            {
                var ports = new[] { 3389, 22 }.Where(p => r.DestinationPortRanges.Any(range => Covers(range, p))).ToList();
                if (ports.Count == 0) continue;
                var portText = r.DestinationPortRanges.Contains("*") ? "every port" : $"TCP {string.Join(" and ", ports)}";
                cell.Failures.Add(new($"{nsg.Name} › {r.Name}", $"Allows {portText} from {string.Join(", ", r.SourceAddressPrefixes.Where(IsAnySource).Take(1))} at priority {r.Priority}",
                    ports.Contains(3389) && ports.Contains(22) ? "RDP and SSH open to the internet are a common way in for attackers."
                    : ports.Contains(3389) ? "RDP open to the internet is a common way in for attackers." : "SSH open to the internet is a common way in for attackers.",
                    nsg.Id));
            }
        Passed(cell, nsgs.Count - cell.Failures.Select(f => f.ResourceId).Distinct().Count(), "NSG");
    }

    private void SubnetNsgs(string sub, GuardrailCell cell)
    {
        var subnets = index.Subnets.Values.Where(s => InSub(s.Id, sub) && !NetworkIndex.PlatformSubnets.Contains(s.Name)).ToList();
        if (subnets.Count == 0) { NotApplicable(cell, "No subnets that need an NSG"); return; }
        foreach (var s in subnets.Where(s => s.NetworkSecurityGroupId is null))
            cell.Failures.Add(new($"{ResourceIds.NameOf(s.VnetId)}/{s.Name}", "No NSG on the subnet",
                index.NicsIn(s.Id) is { Count: > 0 } nics && nics.All(n => n.NetworkSecurityGroupId is not null)
                    ? "Only NIC NSGs filter it, so any new NIC without one is open inside the network."
                    : "Nothing filters traffic to or from it, so anything placed in it is open inside the network.",
                s.Id));
        Passed(cell, subnets.Count(s => s.NetworkSecurityGroupId is not null), "subnet");
    }

    private void OnPrem(string sub, GuardrailCell cell)
    {
        var spokes = SpokePaths(sub).Where(p => p.OnPremises is not (OnPremRoute.NoRoute or OnPremRoute.NoHybridConnectivity or OnPremRoute.Unknown)).ToList();
        if (!HubInScope() && !spokes.Any(p => p.OnPremises == OnPremRoute.ExternalAppliance)) { NotApplicable(cell, NoHub); return; }
        if (spokes.Count == 0) { NotApplicable(cell, "No spoke subnets with a route to on-premises"); return; }
        foreach (var p in spokes.Where(p => p.OnPremises is OnPremRoute.ExpressRoute or OnPremRoute.SiteToSiteVpn))
            cell.Failures.Add(new(p.SubnetName, p.OnPremisesPath.Summary, "Traffic to the datacentre skips firewall rules and logs.",
                p.SubnetId, p.Verified ? Evidence.Confirmed : Evidence.Inferred));
        Passed(cell, spokes.Count(p => p.OnPremises is OnPremRoute.AzureFirewallThenGateway or OnPremRoute.NvaThenGateway or OnPremRoute.ExternalAppliance), "spoke subnet");
        if (spokes.Any(p => p.OnPremises == OnPremRoute.ExternalAppliance)) cell.Note += OutsideNote;
    }

    private void PublicIps(string sub, GuardrailCell cell)
    {
        var pips = index.Inventory.PublicIps.Where(p => InSub(p.Id, sub)).ToList();
        var natPips = index.Inventory.NatGateways.SelectMany(n => n.PublicIpIds).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var fwPips = index.Inventory.Firewalls.SelectMany(f => f.PublicIpIds).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var agwPips = index.Inventory.ApplicationGateways.SelectMany(a => a.PublicIpIds).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var attached = pips.Where(p => p.AttachedToId is not null || natPips.Contains(p.Id) || fwPips.Contains(p.Id) || agwPips.Contains(p.Id)).ToList();
        if (attached.Count == 0) { NotApplicable(cell, pips.Count == 0 ? "No public IPs" : "No public IPs in use"); return; }
        foreach (var pip in attached)
        {
            if (natPips.Contains(pip.Id) || fwPips.Contains(pip.Id) || agwPips.Contains(pip.Id)) continue;
            var type = ResourceTypeOf(pip.AttachedToId!);
            if (ApprovedPipOwners.Contains(type, StringComparer.OrdinalIgnoreCase)) continue;
            var (what, why) = type.ToLowerInvariant() switch
            {
                "networkinterfaces" => (PipOnNic(pip.AttachedToId!), "Use Bastion for admin access instead of a public IP on a VM."),
                _ => ($"Attached to {ResourceIds.NameOf(pip.AttachedToId!)} ({type})", "Workloads should be published through the firewall, Application Gateway or Front Door."),
            };
            cell.Failures.Add(new(pip.Name, what, why, pip.Id));
        }
        Passed(cell, attached.Count - cell.Failures.Count, "public IP");
    }

    private void Dns(string sub, GuardrailCell cell)
    {
        var zones = index.Inventory.PrivateDnsZones.Where(z => InSub(z.Id, sub) && z.Name.StartsWith("privatelink.", StringComparison.OrdinalIgnoreCase)).ToList();
        if (zones.Count == 0) { NotApplicable(cell, "No privatelink zones"); return; }
        var hubs = HubVnetIds();
        if (hubs.Count == 0) { NotApplicable(cell, "No hub VNet in the snapshot (one with a firewall or gateway)"); return; }
        foreach (var z in zones.Where(z => !z.LinkedVnetIds.Any(hubs.Contains)))
            cell.Failures.Add(new(z.Name, z.LinkedVnetIds.Count == 0 ? "Not linked to any VNet" : $"Linked to {string.Join(", ", z.LinkedVnetIds.Take(3).Select(ResourceIds.NameOf))}, not to a hub",
                "Clients that use the hub DNS servers, including on-premises, resolve the public address instead of the private endpoint.", z.Id));
        Passed(cell, zones.Count - cell.Failures.Count, "zone");
    }

    // ----- helpers -----

    /// <summary>Workload subnets in VNets that hold no firewall, VPN or ExpressRoute gateway.</summary>
    private IEnumerable<SubnetPaths> SpokePaths(string sub)
    {
        var hubs = HubVnetIds();
        return _paths!.Where(p => p.SubscriptionId.Equals(sub, StringComparison.OrdinalIgnoreCase) && !hubs.Contains(p.VnetId)
            && !NetworkIndex.PlatformSubnets.Contains(p.SubnetName));
    }

    private HashSet<string>? _hubs;

    private HashSet<string> HubVnetIds() => _hubs ??= new HashSet<string>(
        index.Inventory.Firewalls.Where(f => f.SubnetId is not null).Select(f => ResourceIds.Parent(f.SubnetId!, 2))
            .Concat(index.Inventory.Gateways.Where(g => g.SubnetId is not null).Select(g => g.VnetId))
            .Concat(index.Inventory.NetworkInterfaces.Where(n => n.EnableIpForwarding && n.SubnetId is not null).Select(n => ResourceIds.Parent(n.SubnetId!, 2))),
        StringComparer.OrdinalIgnoreCase);

    private const string NoHub = "No hub firewall or gateway in scope";
    private const string OutsideNote = " (inferred: the next hop is outside this scan)";

    /// <summary>A hub with something that inspects traffic: Azure Firewall or an NVA in scope.</summary>
    private bool HubInScope() => index.AnyFirewallOrNva && HubVnetIds().Count > 0;

    private string PipOnNic(string nicId) =>
        index.Nics.TryGetValue(nicId, out var nic) && nic.VirtualMachineId is not null
            ? $"Public IP attached to VM {ResourceIds.NameOf(nic.VirtualMachineId)}'s NIC" : "Public IP attached to a VM NIC";

    private static void NotApplicable(GuardrailCell cell, string why) { cell.Status = GuardrailStatus.NotApplicable; cell.Note = why; }

    /// <summary>Sets pass or fail and a note such as "1 of 2 spoke subnets pass" or "2 NSGs checked".</summary>
    private static void Passed(GuardrailCell cell, int passed, string noun)
    {
        int failing = cell.Failures.Select(f => f.ResourceId ?? f.Resource).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        int total = Math.Max(passed, 0) + failing;
        if (total == 0) { NotApplicable(cell, $"No {noun}s to check"); return; }
        cell.Status = failing > 0 ? GuardrailStatus.Fail : GuardrailStatus.Pass;
        cell.Note = failing > 0 ? $"{failing} of {total} {noun}{(total == 1 ? "" : "s")} {(failing == 1 ? "fails" : "fail")}" : $"{total} {noun}{(total == 1 ? "" : "s")} checked";
    }

    private static bool InSub(string id, string sub) => ResourceIds.SubscriptionOf(id).Equals(sub, StringComparison.OrdinalIgnoreCase);

    private static bool IsAnySource(string s) => s is "*" or "0.0.0.0/0" or "Any" || s.Equals("Internet", StringComparison.OrdinalIgnoreCase);

    private static bool Covers(string range, int port)
    {
        if (range == "*") return true;
        var parts = range.Split('-');
        return int.TryParse(parts[0], out var lo) && int.TryParse(parts[^1], out var hi) && port >= lo && port <= hi;
    }

    /// <summary>"networkInterfaces" from ".../providers/Microsoft.Network/networkInterfaces/nic-1".</summary>
    private static string ResourceTypeOf(string id)
    {
        var parts = id.Split('/', StringSplitOptions.RemoveEmptyEntries);
        int i = Array.FindIndex(parts, p => p.Equals("providers", StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 2 < parts.Length ? parts[i + 2] : "";
    }
}
