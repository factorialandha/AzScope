using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>Where an inbound flow comes from, as far as the rule's source addresses say.</summary>
public enum InboundSourceKind { Internet, AnySource, OnPremisesOrOther, AzureVnet }

/// <summary>
/// One flow into Azure that a firewall rule allows: a DNAT rule from the internet to a private target, or a network
/// or application rule whose source is outside the scanned VNets and whose destination is inside them.
/// </summary>
public sealed class InboundFlow
{
    public string Firewall { get; set; } = "";
    public string? FirewallId { get; set; }
    public string Policy { get; set; } = "";
    public bool Inherited { get; set; }
    public string Group { get; set; } = "";
    public string Collection { get; set; } = "";
    public string Rule { get; set; } = "";
    /// <summary>DNAT, Network or Application.</summary>
    public string RuleType { get; set; } = "";
    public int Order { get; set; }
    public string Source { get; set; } = "";
    public InboundSourceKind SourceKind { get; set; }
    public string SourceText => SourceKind switch
    {
        InboundSourceKind.AnySource => "Any",
        InboundSourceKind.Internet => "Internet",
        InboundSourceKind.OnPremisesOrOther => "On-premises or other",
        _ => "Azure",
    };
    /// <summary>What the rule names as the destination: the firewall's public IP for DNAT, else the rule's addresses or FQDNs.</summary>
    public string Destination { get; set; } = "";
    /// <summary>Where it ends up: the DNAT translated address and port, or the destination addresses inside Azure.</summary>
    public string Target { get; set; } = "";
    /// <summary>The subnets or VNets the target falls in.</summary>
    public string TargetWhere { get; set; } = "";
    /// <summary>DNAT only: the translated address or FQDN, without the port.</summary>
    public string TargetAddress { get; set; } = "";
    /// <summary>DNAT only: the scanned subnet the translated address is in, if any.</summary>
    public string? TargetSubnetId { get; set; }
    public string Ports { get; set; } = "";
    public string Protocols { get; set; } = "";
    public ExposureRisk Risk { get; set; }
    public string Why { get; set; } = "";
}

/// <summary>
/// The inbound traffic Azure Firewall rules allow, from every firewall's policy (inherited parent policies included)
/// and classic rules: DNAT rules, and network and application rules from outside the scanned VNets into them.
/// Reads the snapshot only and never calls Azure.
/// </summary>
public sealed class InboundFlowAnalyzer(NetworkIndex index)
{
    private static readonly string[] PrivateRanges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"];
    private static readonly int[] ManagementPorts = [22, 3389, 5985, 5986];
    private static readonly int[] DataPorts = [1433, 3306, 5432, 1521, 27017, 6379, 445];
    private readonly FirewallRules _rules = new(index);
    private readonly List<IpPrefix> _azure = index.Inventory.VirtualNetworks.SelectMany(v => v.AddressPrefixes)
        .Select(p => IpPrefix.TryParse(p, out var pp) ? pp : (IpPrefix?)null).OfType<IpPrefix>().ToList();

    /// <summary>Rules left out, with why, such as application rules to public names (that's outbound web traffic).</summary>
    public List<string> Notes { get; } = [];

    public List<InboundFlow> Run()
    {
        Notes.Clear();
        var list = new List<InboundFlow>();
        int outboundApp = 0;
        foreach (var (fw, name) in Sources())
            foreach (var r in _rules.Flatten(fw))
            {
                var type = r.Rule.RuleType switch { "NatRule" => "DNAT", "NetworkRule" => "Network", _ => "Application" };
                if (type != "DNAT" && !r.Action.Equals("Allow", StringComparison.OrdinalIgnoreCase)) continue;
                var src = Classify(r.Sources);
                if (type != "DNAT" && src == InboundSourceKind.AzureVnet) continue;   // east-west or outbound from Azure

                string target, where, addr = "";
                if (type == "DNAT")
                {
                    addr = r.Rule.TranslatedAddress ?? r.Rule.TranslatedFqdn ?? "";
                    target = $"{addr}{(r.Rule.TranslatedPort is { Length: > 0 } tp ? $":{tp}" : "")}";
                    where = Where([addr]);
                }
                else
                {
                    // Only the destinations inside Azure make it inbound; "*" covers every VNet.
                    var inside = r.Destinations.Where(d => d is "*" or "Any" || InAzure(d)).ToList();
                    if (inside.Count == 0)
                    {
                        if (type == "Application") outboundApp++;
                        continue;
                    }
                    target = string.Join(", ", inside.Select(d => d is "*" or "Any" ? "Any (includes every VNet)" : d));
                    where = inside.Any(d => d is "*" or "Any") ? "Every VNet" : Where(inside);
                }

                var ports = type == "Application"
                    ? r.Rule.Protocols.Select(p => p.Contains(':') ? p[(p.IndexOf(':') + 1)..] : "*").Distinct().ToList()
                    : r.Rule.DestinationPorts;
                var targetPorts = type == "DNAT" && r.Rule.TranslatedPort is { Length: > 0 } tport ? [tport] : ports;
                var (risk, why) = Rate(type, src, targetPorts, r.Sources);
                list.Add(new InboundFlow
                {
                    Firewall = name, FirewallId = fw.Id.Length > 0 ? fw.Id : null, Policy = r.PolicyName, Inherited = r.Inherited, Group = r.GroupName,
                    Collection = r.CollectionName, Rule = r.Rule.Name, RuleType = type, Order = r.Order,
                    Source = r.Sources.Count == 0 ? "*" : string.Join(", ", r.Sources), SourceKind = src,
                    Destination = string.Join(", ", r.Destinations), Target = target, TargetWhere = where,
                    TargetAddress = addr, TargetSubnetId = addr.Length > 0 && IpPrefix.TryParse(addr, out _) ? index.SubnetContaining(addr.Split('/')[0]) : null,
                    Ports = ports.Count == 0 ? "*" : string.Join(", ", ports),
                    Protocols = type == "Application" ? string.Join(", ", r.Rule.Protocols.Select(p => p.Split(':')[0])) : r.Rule.Protocols.Count == 0 ? "Any" : string.Join(", ", r.Rule.Protocols),
                    Risk = risk, Why = why,
                });
            }
        if (outboundApp > 0)
            Notes.Add($"{outboundApp} application rule{(outboundApp == 1 ? "" : "s")} from outside Azure to names or addresses outside the scanned VNets aren't listed: that's traffic through the firewall to the internet, not into Azure.");
        return list.OrderByDescending(f => f.Risk).ThenBy(f => f.Firewall, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.Order).ToList();
    }

    public static string Summary(IReadOnlyCollection<InboundFlow> flows)
    {
        if (flows.Count == 0) return "No firewall rule in this snapshot lets traffic into Azure from outside it";
        int fromInternet = flows.Count(f => f.SourceKind is InboundSourceKind.Internet or InboundSourceKind.AnySource);
        return $"{flows.Count} firewall rule{(flows.Count == 1 ? "" : "s")} let traffic into Azure · {fromInternet} from the internet or any source · {flows.Count(f => f.RuleType == "DNAT")} DNAT";
    }

    /// <summary>Every firewall, plus policies no firewall in the snapshot uses (their rules apply wherever they're attached).</summary>
    private IEnumerable<(AzureFirewall Fw, string Name)> Sources()
    {
        foreach (var fw in index.Inventory.Firewalls.OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase)) yield return (fw, fw.Name);
        var used = index.Inventory.Firewalls.Select(f => f.FirewallPolicyId).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var parents = index.Inventory.FirewallPolicies.Select(p => p.BasePolicyId).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var p in index.Inventory.FirewallPolicies.Where(p => !used.Contains(p.Id) && !parents.Contains(p.Id)).OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
            yield return (new AzureFirewall { Id = "", Name = p.Name, FirewallPolicyId = p.Id }, $"No firewall in this snapshot ({p.Name})");
    }

    private InboundSourceKind Classify(IReadOnlyList<string> sources)
    {
        if (sources.Count == 0 || sources.Any(s => s is "*" or "Any" or "0.0.0.0/0" or "Internet")) return InboundSourceKind.AnySource;
        if (sources.Any(s => IpPrefix.TryParse(First(s), out var p) && !PrivateRanges.Any(r => IpPrefix.Parse(r).Contains(p)))) return InboundSourceKind.Internet;
        if (sources.All(InAzure)) return InboundSourceKind.AzureVnet;
        return InboundSourceKind.OnPremisesOrOther;
    }

    /// <summary>An address, prefix or range that lies inside the scanned VNets' address space.</summary>
    private bool InAzure(string address)
    {
        if (!IpPrefix.TryParse(First(address), out var p)) return false;
        return _azure.Any(a => a.Contains(p) || (p.Length > 0 && p.Contains(a) && !address.Contains('-')));
    }

    private static string First(string address) => address.Contains('-') ? address[..address.IndexOf('-')] : address;

    private string Where(IEnumerable<string> addresses)
    {
        var names = new List<string>();
        foreach (var a in addresses)
        {
            var ip = First(a).Split('/')[0];
            if (index.SubnetContaining(ip) is { } sid && index.Subnets.TryGetValue(sid, out var sn)) names.Add($"{sn.Name} ({ResourceIds.NameOf(sn.VnetId)})");
            else if (index.VnetContaining(ip) is { } v) names.Add(ResourceIds.NameOf(v.VnetId));
        }
        return names.Count == 0 ? "Outside the scanned VNets" : string.Join(", ", names.Distinct().Take(4)) + (names.Distinct().Count() > 4 ? ", …" : "");
    }

    private static (ExposureRisk, string) Rate(string type, InboundSourceKind src, IReadOnlyList<string> ports, IReadOnlyList<string> sources)
    {
        bool open = src is InboundSourceKind.AnySource or InboundSourceKind.Internet;
        bool anyPort = ports.Count == 0 || ports.Any(p => p is "*" or "Any" or "0-65535" or "1-65535");
        var mgmt = ManagementPorts.Where(m => ports.Any(p => NsgEvaluator.PortMatches(p, m))).ToList();
        var data = DataPorts.Where(m => ports.Any(p => NsgEvaluator.PortMatches(p, m))).ToList();
        var from = src == InboundSourceKind.AnySource ? "any source" : src == InboundSourceKind.Internet ? $"public addresses ({string.Join(", ", sources.Take(3))})" : "outside the scanned VNets";
        if (open && anyPort) return (ExposureRisk.High, $"Every port is open to {from}.");
        if (open && mgmt.Count > 0) return (ExposureRisk.High, $"Remote management (port {string.Join(", ", mgmt)}) is open to {from}. Use Bastion or just-in-time access instead.");
        if (open && data.Count > 0) return (ExposureRisk.High, $"A database or file port ({string.Join(", ", data)}) is open to {from}.");
        if (src == InboundSourceKind.AnySource) return (ExposureRisk.Medium, $"Open to any source{(type == "DNAT" ? " on the firewall's public IP" : "")}. Narrow the source if you can.");
        if (open) return (ExposureRisk.Medium, $"From {from}.");
        if (anyPort) return (ExposureRisk.Medium, "Every port is open from outside the scanned VNets (on-premises or another network).");
        return (ExposureRisk.Low, "From on-premises or another network, on named ports.");
    }
}
