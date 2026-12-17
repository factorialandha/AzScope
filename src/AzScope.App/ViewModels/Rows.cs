using AzScope.Core.Analysis;

namespace AzScope.App.ViewModels;

public sealed record SubnetItem(string Id, string Name, string Vnet, string Subscription, string Prefix)
{
    public string Display => $"{Name} · {Vnet}";
    public override string ToString() => Display; // used by type-to-search in the picker
}

public sealed record OptionItem(string? Id, string Name)
{
    public override string ToString() => Name;
}

/// <summary>A subscription in the diagram's subscription picker. Several can be ticked; none ticked shows them all.</summary>
public sealed partial class SubscriptionPick(string id, string name) : CommunityToolkit.Mvvm.ComponentModel.ObservableObject
{
    public string Id { get; } = id;
    public string Name { get; } = name;
    [CommunityToolkit.Mvvm.ComponentModel.ObservableProperty] private bool _isSelected;
    /// <summary>Matches the picker's search box (by name or ID).</summary>
    [CommunityToolkit.Mvvm.ComponentModel.ObservableProperty] private bool _isShown = true;
    public override string ToString() => Name;
}

public sealed record PathStep(string Label, string Detail, bool External);

public sealed record EgressRow(
    string SubnetId, string Subscription, string Vnet, string Subnet, string Prefix,
    string Internet, string InternetClass, string NextHop, string Nsg, string OnPrem, string Check, string CheckKind, string Source);

public sealed record RouteRow(string Source, string Prefix, string NextHopType, string NextHopIp, string State, string Note, bool IsWinner);

public sealed record FirewallRuleRow(
    int Order, string Policy, bool Inherited, string Group, string Collection, string Action, string Name, string Type,
    string Sources, string Destinations, string Ports, bool IsHit)
{
    public string PolicyDisplay => Inherited ? $"{Policy} (inherited)" : Policy;
}

/// <summary>One flow into Azure that a firewall rule allows, for the Inbound flows grid.</summary>
public sealed record InboundFlowRow(string Risk, int RiskRank, string Firewall, string Policy, string Collection, string Rule, string Type,
    string SourceKind, string Source, string Destination, string Target, string TargetWhere, string Ports, string Protocols, string Why)
{
    public bool HasRisk => true;
    /// <summary>What the flow reaches and where, with the address the rule names, for the grid's second line and the details pane.</summary>
    public string ReachesDetail => string.Join(" · ", new[] { TargetWhere.Length > 0 ? $"in {TargetWhere}" : "", Destination }.Where(x => x.Length > 0));
    public static InboundFlowRow From(AzScope.Core.Analysis.InboundFlow f) => new(
        f.Risk.ToString(), (int)f.Risk, f.Firewall, f.Inherited ? $"{f.Policy} (inherited)" : f.Policy, $"{f.Group} › {f.Collection}", f.Rule, f.RuleType,
        f.SourceText, f.Source, f.Destination, f.Target, f.TargetWhere, f.Ports, f.Protocols, f.Why);
}

public sealed record NsgRuleRow(int Priority, string Name, string Direction, string Access, string Protocol, string Source, string Destination, string Ports, bool IsDefault, bool Risky, string Note = "")
{
    public bool Shadowed => Note.StartsWith("Never", StringComparison.Ordinal);
}

/// <summary>A network finding. Inbound: the internet can reach its resource. Bypass: its subnet leaves for the internet without the firewall.</summary>
public sealed record FindingRow(string Severity, string Code, string Title, string Detail, string ResourceId, bool Inferred = false, FindingExposureKind Exposure = FindingExposureKind.None)
{
    public bool Inbound => Exposure.HasFlag(FindingExposureKind.Inbound);
    public bool Bypass => Exposure.HasFlag(FindingExposureKind.OutboundBypass);
    /// <summary>For sorting the Exposure column: inbound first, then outbound bypass.</summary>
    public int ExposureRank => FindingExposure.Rank(Exposure);
}

public sealed record HybridRow(string Kind, string Name, string Detail, string Status);

public sealed record ExternalRow(string Name, string Kind, string Reason, string ReferencedBy, string Id);

public sealed record DnsVnetRow(string Vnet, string Subscription, string Servers, string ServedBy, string Zones, string Note, string Forwarding = "");
public sealed record DnsForwardRow(string Ruleset, string Subscription, string Domain, string Targets, string Where, string State, string LinkedVnets);

public sealed record DnsZoneRow(string Zone, string Subscription, string LinkedVnets);

public sealed record ChangeRow(string Kind, string Area, string Name, string Detail, bool Regression, string ResourceId);
