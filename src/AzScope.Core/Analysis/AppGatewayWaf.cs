using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>What the WAF on an Application Gateway does, weakest first.</summary>
public enum AppGatewayWafState { None, Off, Detection, NotRead, Prevention }

/// <summary>
/// The WAF on an Application Gateway. A policy on a listener or URL path replaces the gateway's own there, so the state
/// is that of the weakest one in use. Reads the snapshot only.
/// </summary>
/// <param name="PolicyName">The policy that decides the state, or null for no WAF or the gateway's inline configuration.</param>
/// <param name="Partial">True when other listeners or paths on the gateway do better.</param>
public sealed record AppGatewayWaf(AppGatewayWafState State, string? PolicyName, bool Partial)
{
    /// <summary>True when a WAF looks at the requests, even if it only logs them.</summary>
    public bool Inspects => State is not (AppGatewayWafState.None or AppGatewayWafState.Off);

    private string ModeText => State switch
    {
        AppGatewayWafState.Off => "turned off", AppGatewayWafState.Detection => "detection mode",
        AppGatewayWafState.Prevention => "prevention mode", _ => "mode not read",
    };

    /// <summary>What stands in front, for the exposure list: "WAF policy waf-web, detection mode" or "None".</summary>
    public string InFront => State == AppGatewayWafState.None ? (Partial ? "None on some listeners" : "None")
        : $"{(PolicyName is null ? "WAF" : $"WAF policy {PolicyName}")}, {ModeText}{(Partial ? " on some listeners or paths" : "")}";

    public static AppGatewayWaf Of(ApplicationGateway gateway, Inventory inv)
    {
        (AppGatewayWafState State, string? Name) Policy(string id)
        {
            var p = inv.AppGatewayWafPolicies.FirstOrDefault(x => x.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            var state = p is null ? AppGatewayWafState.NotRead : !p.Enabled ? AppGatewayWafState.Off
                : p.Mode.Equals("Detection", StringComparison.OrdinalIgnoreCase) ? AppGatewayWafState.Detection
                : p.Mode.Equals("Prevention", StringComparison.OrdinalIgnoreCase) ? AppGatewayWafState.Prevention : AppGatewayWafState.NotRead;
            return (state, p?.Name ?? ResourceIds.NameOf(id));
        }
        var inUse = gateway.OverridePolicyIds.Select(Policy).ToList();
        // The gateway's own WAF covers every listener without a policy of its own.
        if (inUse.Count == 0 || gateway.ListenersWithoutPolicy > 0)
            inUse.Add(gateway.FirewallPolicyId is { } id ? Policy(id)
                : !gateway.WafConfigEnabled ? (AppGatewayWafState.None, null)
                : (gateway.WafMode.Equals("Detection", StringComparison.OrdinalIgnoreCase) ? AppGatewayWafState.Detection : AppGatewayWafState.Prevention, null));
        var (state, name) = inUse.MinBy(x => x.State);
        return new(state, name, inUse.Any(x => x.State != state));
    }
}
