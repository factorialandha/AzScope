using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// G4 and G6: what protects the internet edge. DDoS Network Protection on VNets whose resources have public IPs,
/// and the threat intelligence and IDPS modes of Azure Firewalls. Reads the snapshot only and never calls Azure.
/// </summary>
public static class EdgeProtection
{
    /// <summary>The VNet a public IP's resource sits in, or null (vWAN hub, NAT gateway, or not in the snapshot).</summary>
    public static string? VnetOf(NetworkIndex index, PublicIpAddress ip)
    {
        var id = ip.AttachedToId;
        if (id is null) return null;
        string? subnet = null;
        if (index.Nics.TryGetValue(id, out var nic)) subnet = nic.SubnetId;
        else if (index.Firewalls.TryGetValue(id, out var fw)) subnet = fw.SubnetId;
        else if (index.Gateways.TryGetValue(id, out var gw)) subnet = gw.SubnetId;
        else if (index.Inventory.ApplicationGateways.FirstOrDefault(a => a.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) is { } agw) subnet = agw.SubnetId;
        // A load balancer is placed by its backends: NICs or VM scale sets.
        else if (index.Inventory.LoadBalancers.FirstOrDefault(l => l.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) is { } lb)
            subnet = lb.BackendNicIds.Select(n => index.Nics.GetValueOrDefault(n)?.SubnetId).FirstOrDefault(s => s is not null)
                ?? lb.InboundRules.SelectMany(r => r.BackendScaleSetNics).Select(n => index.ScaleSets.GetValueOrDefault(ResourceIds.Parent(n, 2))?.Nics.FirstOrDefault()?.SubnetId).FirstOrDefault(s => s is not null);
        return subnet is null ? null : ResourceIds.Parent(subnet, 2);
    }

    /// <summary>
    /// True when the IP has no DDoS protection: its own mode is Disabled, or it inherits from a VNet without a plan.
    /// null when the snapshot doesn't say (taken before it was read, or the VNet isn't in it).
    /// </summary>
    public static bool? Unprotected(NetworkIndex index, PublicIpAddress ip)
    {
        if (ip.DdosProtectionMode.Equals("Enabled", StringComparison.OrdinalIgnoreCase)) return false;
        if (ip.DdosProtectionMode.Equals("Disabled", StringComparison.OrdinalIgnoreCase)) return true;
        var vnet = VnetOf(index, ip) is { } v ? index.Vnets.GetValueOrDefault(v) : null;
        return vnet?.DdosProtection is { } on ? !on : null;
    }

    /// <summary>The firewall's effective threat intelligence mode: its policy's, or the stricter of policy and parent.</summary>
    public static string ThreatIntelMode(NetworkIndex index, AzureFirewall fw)
    {
        if (fw.FirewallPolicyId is null) return fw.ThreatIntelMode;
        return Stricter(Chain(index, fw.FirewallPolicyId).Select(p => p.ThreatIntelMode));
    }

    /// <summary>The effective IDPS mode (the stricter of policy and parent), or null when not read or not a Premium policy.</summary>
    public static string? IdpsMode(NetworkIndex index, AzureFirewall fw)
    {
        if (fw.FirewallPolicyId is null) return null;
        var chain = Chain(index, fw.FirewallPolicyId).ToList();
        if (chain.Count == 0 || !chain[0].SkuTier.Equals("Premium", StringComparison.OrdinalIgnoreCase)) return null;
        if (chain.Any(p => p.IntrusionDetectionMode is null)) return null;
        return Stricter(chain.Select(p => p.IntrusionDetectionMode!));
    }

    private static IEnumerable<FirewallPolicy> Chain(NetworkIndex index, string policyId)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (string? id = policyId; id is not null && seen.Add(id) && index.Policies.TryGetValue(id, out var p); id = p.BasePolicyId)
            yield return p;
    }

    private static int Rank(string mode) => mode.ToLowerInvariant() switch { "deny" => 2, "alert" => 1, "off" => 0, _ => -1 };

    private static string Stricter(IEnumerable<string> modes) =>
        modes.Where(m => Rank(m) >= 0).OrderByDescending(Rank).FirstOrDefault() ?? "";

    public static IEnumerable<Finding> Findings(NetworkIndex index)
    {
        // DDoS: one finding per VNet whose resources have unprotected public IPs.
        var byVnet = index.Inventory.PublicIps
            .Where(ip => ip.AttachedToId is not null && Unprotected(index, ip) == true)
            .GroupBy(ip => VnetOf(index, ip), StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Key is not null && index.Vnets.ContainsKey(g.Key));
        foreach (var g in byVnet.OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var vnet = index.Vnets[g.Key!];
            var ips = g.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ToList();
            var names = string.Join(", ", ips.Take(5).Select(i => i.IpAddress is null ? i.Name : $"{i.Name} ({i.IpAddress})"))
                + (ips.Count > 5 ? $" and {ips.Count - 5} more" : "");
            yield return new Finding
            {
                Code = "DDOS-NOT-PROTECTED", Severity = Severity.Low, ResourceId = vnet.Id,
                Title = $"{vnet.Name} has {ips.Count} public IP{(ips.Count == 1 ? "" : "s")} without DDoS protection",
                Detail = $"Public IPs: {names}. Azure's default infrastructure protection still applies, but it isn't tuned to your traffic and gives no alerts, metrics or cost protection. "
                    + "Link a DDoS Network Protection plan to the VNet, or turn on DDoS IP Protection for these IPs. A Network Protection plan is billed per plan and covers up to 100 public IPs across VNets; IP Protection is billed per IP, so it is usually cheaper for one or two.",
            };
        }

        // Firewalls: threat intelligence and IDPS.
        foreach (var fw in index.Inventory.Firewalls.OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase))
        {
            var ti = ThreatIntelMode(index, fw);
            bool basic = fw.SkuTier.Equals("Basic", StringComparison.OrdinalIgnoreCase);   // Basic supports Alert only
            if (basic && ti.Equals("Alert", StringComparison.OrdinalIgnoreCase)) ti = "";
            if (ti.Equals("Off", StringComparison.OrdinalIgnoreCase) || ti.Equals("Alert", StringComparison.OrdinalIgnoreCase))
            {
                bool off = ti.Equals("Off", StringComparison.OrdinalIgnoreCase);
                yield return new Finding
                {
                    Code = "FW-THREATINTEL-WEAK", Severity = off ? Severity.Medium : Severity.Low, ResourceId = fw.Id,
                    Title = off ? $"Firewall {fw.Name} has threat intelligence turned off" : $"Firewall {fw.Name} only alerts on known malicious addresses",
                    Detail = (off ? "Traffic to and from addresses and domains on Microsoft's threat intelligence feed isn't even logged. "
                                  : "Traffic to and from addresses and domains on Microsoft's threat intelligence feed is logged but let through. ")
                        + "Set threat intelligence to \"Alert and deny\"" + (fw.FirewallPolicyId is null ? " on the firewall." : $" in policy {ResourceIds.NameOf(fw.FirewallPolicyId)}."),
                };
            }
            var idps = IdpsMode(index, fw);
            if (idps is not null && !idps.Equals("Deny", StringComparison.OrdinalIgnoreCase))
            {
                bool off = idps.Equals("Off", StringComparison.OrdinalIgnoreCase);
                yield return new Finding
                {
                    Code = "FW-IDPS-WEAK", Severity = off ? Severity.Medium : Severity.Low, ResourceId = fw.Id,
                    Title = off ? $"Firewall {fw.Name} is Premium but IDPS is off" : $"Firewall {fw.Name} IDPS only alerts",
                    Detail = (off ? "The policy is Premium, which includes intrusion detection and prevention, but it isn't turned on, so known exploit and malware patterns pass through. "
                                  : "IDPS logs known exploit and malware patterns but doesn't block them. ")
                        + $"Set IDPS to \"Alert and deny\" in policy {ResourceIds.NameOf(fw.FirewallPolicyId!)}, after a period in Alert mode to check for false positives.",
                };
            }
        }
    }
}
