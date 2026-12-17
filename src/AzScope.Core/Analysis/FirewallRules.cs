using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>One rule in Azure Firewall processing order, with inheritance and IP groups resolved.</summary>
public sealed record FlatRule(
    int Order, string PolicyName, bool Inherited, string GroupName, int GroupPriority,
    string CollectionName, int CollectionPriority, string Action, FirewallRule Rule,
    IReadOnlyList<string> Sources, IReadOnlyList<string> Destinations);

public sealed record FlowQuery(string? SourceIp, string? Destination, int? Port, string? Protocol);

/// <summary>Flattens Firewall Policy hierarchies and answers "which rule would this flow hit?".</summary>
public sealed class FirewallRules(NetworkIndex index)
{
    /// <summary>
    /// Processing order: DNAT, then network, then application rules. Within each, parent policy
    /// groups come before the child's, then by group priority, then collection priority.
    /// </summary>
    public List<FlatRule> Flatten(AzureFirewall fw)
    {
        var groups = new List<(FirewallPolicy? Policy, bool Inherited, RuleCollectionGroup Group)>();
        if (fw.FirewallPolicyId is not null && index.Policies.TryGetValue(fw.FirewallPolicyId, out var policy))
        {
            var chain = new List<FirewallPolicy>();
            for (var p = policy; p is not null && chain.Count < 10; p = p.BasePolicyId is null ? null : index.Policies.GetValueOrDefault(p.BasePolicyId))
                chain.Insert(0, p);
            foreach (var p in chain)
                foreach (var g in p.RuleCollectionGroups)
                    groups.Add((p, !p.Id.Equals(policy.Id, StringComparison.OrdinalIgnoreCase), g));
        }
        foreach (var g in fw.ClassicRuleCollections) groups.Add((null, false, g));

        var policyOrder = groups.Select(g => g.Policy?.Id ?? "").Distinct().ToList();
        var result = new List<FlatRule>();
        int order = 0;
        foreach (var type in new[] { "NatRule", "NetworkRule", "ApplicationRule" })
            foreach (var (pol, inherited, g) in groups.OrderBy(x => policyOrder.IndexOf(x.Policy?.Id ?? "")).ThenBy(x => x.Group.Priority))
                foreach (var rc in g.RuleCollections.OrderBy(c => c.Priority))
                    foreach (var r in rc.Rules.Where(r => r.RuleType == type))
                        result.Add(new FlatRule(++order, pol?.Name ?? "classic", inherited, g.Name, g.Priority, rc.Name, rc.Priority,
                            rc.Kind == "Nat" ? "DNAT" : rc.Action, r,
                            r.SourceAddresses.Concat(r.SourceIpGroups.SelectMany(ExpandGroup)).ToList(),
                            r.DestinationAddresses.Concat(r.DestinationIpGroups.SelectMany(ExpandGroup)).Concat(r.DestinationFqdns).Concat(r.TargetFqdns).Concat(r.FqdnTags.Select(t => $"tag:{t}")).ToList()));
        return result;
    }

    private IEnumerable<string> ExpandGroup(string id) =>
        index.IpGroups.TryGetValue(id, out var g) ? g.IpAddresses : [$"ipgroup:{ResourceIds.NameOf(id)}"];

    /// <summary>The first rule the flow would hit, or null if it falls through to the implicit deny.</summary>
    public FlatRule? FirstMatch(IEnumerable<FlatRule> rules, FlowQuery q) => rules.FirstOrDefault(r => Matches(r, q));

    public static bool Matches(FlatRule r, FlowQuery q)
    {
        if (q.SourceIp is { Length: > 0 } && !r.Sources.Any(s => AddrMatch(s, q.SourceIp))) return false;
        if (q.Destination is { Length: > 0 } && !r.Destinations.Any(d => AddrMatch(d, q.Destination) || FqdnMatch(d, q.Destination))) return false;
        if (q.Port is int port)
        {
            var ports = r.Rule.RuleType == "ApplicationRule"
                ? r.Rule.Protocols.Select(p => p.Contains(':') ? p[(p.IndexOf(':') + 1)..] : "*")
                : r.Rule.DestinationPorts;
            if (!ports.Any(p => NsgEvaluator.PortMatches(p, port))) return false;
        }
        if (q.Protocol is { Length: > 0 } proto && r.Rule.RuleType != "ApplicationRule"
            && r.Rule.Protocols.Count > 0 && !r.Rule.Protocols.Any(p => p is "Any" or "*" || p.Equals(proto, StringComparison.OrdinalIgnoreCase)))
            return false;
        return true;
    }

    /// <summary>Free-text filter used by the Firewall rules tab: matches IP, port, FQDN or name.</summary>
    public static bool TextMatches(FlatRule r, string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return true;
        text = text.Trim();
        if (IpPrefix.TryParse(text, out _) && (r.Sources.Any(s => AddrMatch(s, text)) || r.Destinations.Any(d => AddrMatch(d, text)))) return true;
        if (int.TryParse(text, out var port) && r.Rule.DestinationPorts.Concat(r.Rule.Protocols.Select(p => p.Contains(':') ? p[(p.IndexOf(':') + 1)..] : "")).Any(p => p.Length > 0 && NsgEvaluator.PortMatches(p, port))) return true;
        if (r.Destinations.Any(d => FqdnMatch(d, text))) return true;
        return r.Rule.Name.Contains(text, StringComparison.OrdinalIgnoreCase)
            || r.CollectionName.Contains(text, StringComparison.OrdinalIgnoreCase)
            || r.Destinations.Any(d => d.Contains(text, StringComparison.OrdinalIgnoreCase))
            || r.Sources.Any(s => s.Contains(text, StringComparison.OrdinalIgnoreCase));
    }

    private static bool AddrMatch(string rule, string ip)
    {
        if (rule is "*" or "Any") return true;
        if (!IpPrefix.TryParse(ip, out var probe)) return false;
        if (IpPrefix.TryParse(rule, out var p)) return p.Contains(probe);
        var dash = rule.IndexOf('-');
        if (dash > 0 && IpPrefix.TryParse(rule[..dash], out var lo) && IpPrefix.TryParse(rule[(dash + 1)..], out var hi))
            return probe.Network >= lo.Network && probe.Network <= hi.Network;
        return false;
    }

    private static bool FqdnMatch(string rule, string fqdn)
    {
        if (IpPrefix.TryParse(fqdn, out _)) return false;
        if (rule == "*") return true;
        if (rule.StartsWith("*.")) return fqdn.EndsWith(rule[1..], StringComparison.OrdinalIgnoreCase) || fqdn.Equals(rule[2..], StringComparison.OrdinalIgnoreCase);
        return rule.Equals(fqdn, StringComparison.OrdinalIgnoreCase);
    }
}
