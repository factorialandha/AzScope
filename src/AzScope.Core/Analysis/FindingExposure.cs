using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>How a finding's resource touches the internet, kept apart so a filter for one doesn't show the other.</summary>
[Flags]
public enum FindingExposureKind
{
    None = 0,
    /// <summary>The internet can reach the resource or its subnet (an entry point or target from the Exposure analysis).</summary>
    Inbound = 1,
    /// <summary>Its subnet reaches the internet without going through the firewall. Outbound only: nothing says it can be reached.</summary>
    OutboundBypass = 2,
}

/// <summary>
/// Tags findings with <see cref="FindingExposureKind"/>: inbound from the Exposure analysis's resource ids (entry points,
/// targets and their subnets), outbound bypass from subnets whose path check is "Bypass".
/// </summary>
public sealed class FindingExposure(IEnumerable<string> inboundIds, IEnumerable<string> bypassSubnetIds, Func<string, string?> subnetOf)
{
    private readonly HashSet<string> _inbound = new(inboundIds, StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _bypass = new(bypassSubnetIds, StringComparer.OrdinalIgnoreCase);

    /// <summary>The subnets whose internet path skips the firewall.</summary>
    public static IEnumerable<string> BypassSubnets(Snapshot s) => s.Paths.Where(p => p.PolicyCheck == "Bypass").Select(p => p.SubnetId);

    public FindingExposureKind Of(string? resourceId)
    {
        if (string.IsNullOrEmpty(resourceId)) return FindingExposureKind.None;
        var id = resourceId;
        var cut = id.IndexOf("/ipConfigurations/", StringComparison.OrdinalIgnoreCase);
        if (cut > 0) id = id[..cut];
        var subnet = subnetOf(id);
        var kind = FindingExposureKind.None;
        if (_inbound.Contains(id) || subnet is not null && _inbound.Contains(subnet)) kind |= FindingExposureKind.Inbound;
        if (_bypass.Contains(id) || subnet is not null && _bypass.Contains(subnet)) kind |= FindingExposureKind.OutboundBypass;
        return kind;
    }

    /// <summary>
    /// Whether a finding passes the filters: with neither ticked, every finding; otherwise those with any ticked kind.
    /// </summary>
    public static bool Passes(FindingExposureKind kind, bool onlyInbound, bool onlyBypass) =>
        !onlyInbound && !onlyBypass
        || onlyInbound && kind.HasFlag(FindingExposureKind.Inbound)
        || onlyBypass && kind.HasFlag(FindingExposureKind.OutboundBypass);

    /// <summary>Inbound first ("we care about exposure"), then outbound bypass, then the rest.</summary>
    public static int Rank(FindingExposureKind kind) => kind.HasFlag(FindingExposureKind.Inbound) ? 0 : kind.HasFlag(FindingExposureKind.OutboundBypass) ? 1 : 2;
}
