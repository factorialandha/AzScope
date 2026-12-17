using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// G19: which Azure Policy definitions back each guardrail in a subscription. A guardrail a Deny policy enforces can't
/// regress; one that is only audited or only observed here can. Matches built-in definitions by id and custom ones
/// (such as Azure Landing Zones' Deny-Subnet-Without-Nsg) by name or initiative reference id.
/// </summary>
public static class GuardrailPolicies
{
    private static readonly Dictionary<string, string> BuiltIns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["83a86a26-fd1f-447c-b59d-e51f44264114"] = "pip",   // Network interfaces should not have public IPs
        ["e71308d3-144b-4262-b144-efdc3cc90517"] = "nsg",   // Subnets should be associated with a Network Security Group
    };

    private static readonly (string Rule, string[] Keys)[] Names =
    [
        ("mgmt", ["mgmtports", "managementport", "rdpfrominternet", "sshfrominternet"]),
        ("nsg", ["subnetwithoutnsg", "subnetnsg", "nsgonsubnet"]),
        ("egress", ["subnetwithoutudr", "subnetudr", "routetableonsubnet", "defaultroute"]),
        ("pip", ["denypublicip", "nopublicip", "publicipdeny"]),
    ];

    private static string Norm(string s) => new(s.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());

    /// <summary>The guardrail rule id a policy definition backs, or null.</summary>
    public static string? RuleOf(PolicyRuleState p)
    {
        var name = ResourceIds.NameOf(p.DefinitionId);
        if (BuiltIns.TryGetValue(name, out var rule)) return rule;
        var text = Norm(name) + " " + Norm(p.ReferenceId);
        foreach (var (r, keys) in Names)
            if (keys.Any(text.Contains)) return r;
        return null;
    }

    /// <summary>How a policy acts on the guardrail: enforced, not enforced, audited or deployed; null when disabled.</summary>
    public static string? How(PolicyRuleState p) => p.Effect switch
    {
        "" => p.Enforced ? "Assigned (effect not known: no compliance data)" : "Assigned, not enforced (DoNotEnforce; effect not known)",
        "deny" => p.Enforced ? "Enforced by Deny" : "Deny, but the assignment doesn't enforce it (DoNotEnforce)",
        "audit" or "auditifnotexists" => "Audited only",
        "deployifnotexists" or "modify" or "append" => p.Enforced ? "Applied by policy (deploy or modify)" : "Deploy or modify, not enforced",
        "denyaction" => p.Enforced ? "Enforced by DenyAction" : "DenyAction, not enforced",
        _ => null,
    };

    /// <summary>No assignment in scope has a definition known to back the guardrail (a custom one may, under another name).</summary>
    public const string NoPolicy = "No assigned Azure Policy recognised for this: it is observed here, not known to be enforced";

    /// <summary>
    /// One line for a guardrail in one subscription, such as "Enforced by Deny: Deny-Subnet-Without-Nsg (assignment
    /// Deny-Subnet-Without-Nsg)" or <see cref="NoPolicy"/>. Null when policy wasn't read.
    /// </summary>
    public static string? Describe(Inventory inv, string ruleId, string subscriptionId)
    {
        if (!inv.PoliciesRead) return null;
        var hits = inv.PolicyRules
            .Where(p => p.SubscriptionId.Equals(subscriptionId, StringComparison.OrdinalIgnoreCase) && RuleOf(p) == ruleId && How(p) is not null)
            .OrderBy(p => p.Effect == "deny" && p.Enforced ? 0 : p.Effect == "deny" ? 1 : p.Effect.Length == 0 ? 2 : 3)
            .ToList();
        if (hits.Count == 0) return NoPolicy;
        return string.Join("; ", hits.Take(3).Select(p =>
        {
            var what = p.ReferenceId.Length > 0 ? p.ReferenceId : ResourceIds.NameOf(p.DefinitionId);
            var nc = p.NonCompliant > 0 ? $", {p.NonCompliant} non-compliant" : "";
            return $"{How(p)}: {what} (assignment {p.AssignmentName}{nc})";
        })) + (hits.Count > 3 ? $"; and {hits.Count - 3} more" : "");
    }
}
