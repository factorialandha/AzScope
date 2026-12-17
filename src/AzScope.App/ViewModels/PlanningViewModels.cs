using System.Collections.ObjectModel;
using System.Globalization;
using AzScope.Core.Analysis;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.ViewModels;

/// <summary>One unused resource in the Orphans tab.</summary>
public sealed record OrphanRow(string Kind, string Name, string Subscription, string Why, decimal MonthlyUsd, string ResourceId)
{
    public string Cost => MonthlyUsd > 0 ? MonthlyUsd.ToString("$#,##0.00", CultureInfo.InvariantCulture) : "free";

    public static string KindText(OrphanKind k) => k switch
    {
        OrphanKind.PublicIp => "Public IP",
        OrphanKind.Nsg => "NSG",
        OrphanKind.RouteTable => "Route table",
        OrphanKind.EmptySubnet => "Empty subnet",
        OrphanKind.GatewayWithoutConnections => "Gateway, no connections",
        OrphanKind.NatGatewayWithoutSubnets => "NAT gateway, no subnets",
        _ => k.ToString(),
    };
}

/// <summary>
/// The Orphans tab (F5): network resources that nothing uses, with a rough monthly cost. It reports only:
/// there is no delete button, and nothing in Azure changes.
/// </summary>
public sealed partial class OrphansViewModel(MainViewModel main) : ObservableObject
{
    private object? _loadedFor;

    [ObservableProperty] private bool _hasSnapshot;
    [ObservableProperty] private string _headline = "Open or scan a snapshot to find unused network resources.";

    public ObservableCollection<OrphanRow> Rows { get; } = [];
    public static string PriceNote => OrphanFinder.PriceNote;

    public async void Refresh(bool force = false)
    {
        var snap = main.Snapshot;
        if (!force && ReferenceEquals(snap, _loadedFor)) return;
        _loadedFor = snap;
        HasSnapshot = snap is not null;
        List<Orphan> list;
        try { list = await Task.Run(main.Orphans); }
        catch (Exception ex) { Headline = $"Could not look for unused resources: {ex.Message}"; return; }
        if (!ReferenceEquals(main.Snapshot, snap)) return;   // a newer snapshot opened while this ran
        Rows.Clear();
        foreach (var o in list) Rows.Add(new OrphanRow(OrphanRow.KindText(o.Kind), o.Name, o.SubscriptionName, o.Why, o.MonthlyUsd, o.ResourceId));
        Headline = snap is null ? "Open or scan a snapshot to find unused network resources." : OrphanFinder.Summary(list);
    }

    public string AsText()
    {
        var sb = new System.Text.StringBuilder().AppendLine(Headline);
        foreach (var r in Rows) sb.AppendLine($"{r.Kind}\t{r.Name}\t{r.Subscription}\t{r.Cost}\t{r.Why}");
        return sb.AppendLine().AppendLine(PriceNote).ToString();
    }
}

public sealed record UsageRow(string Subnet, string Vnet, string Subscription, string Prefix, long Usable, long Used, long Free, double Percent,
    string Evidence, string SubnetId)
{
    public string PercentText => $"{Percent:0.#}%";
    public double Bar => Math.Clamp(Percent / 100.0, 0, 1);
    public string Level => Percent >= 90 ? "High" : Percent >= 75 ? "Medium" : "Low";
}

public sealed record FreeRangeRow(string Vnet, string VnetPrefix, string Prefix, long Addresses);

public sealed record OverlapRow(string A, string APrefix, string B, string BPrefix, string Kind, bool Breaks, string Why)
{
    public string Impact => Breaks ? "Breaks routing" : "Overlaps";
}

public sealed record ConflictRow(string Kind, string Name, string Prefix, string? ResourceId);

/// <summary>
/// The IP addresses tab (F4): overlaps, how full each subnet is, free ranges per VNet, and a check for a
/// proposed prefix. Snapshot only; nothing in Azure changes.
/// </summary>
public sealed partial class IpPlanViewModel(MainViewModel main) : ObservableObject
{
    private object? _loadedFor;

    [ObservableProperty] private bool _hasSnapshot;
    [ObservableProperty] private string _headline = "Open or scan a snapshot to plan address space.";
    [ObservableProperty] private string _proposed = "";
    [ObservableProperty] private string _checkResult = "";
    [ObservableProperty] private string _checkKind = "";   // Free, Conflict, Error
    [ObservableProperty] private string _overlapsTitle = "Overlapping ranges";
    [ObservableProperty] private bool _noFreeRanges;

    public ObservableCollection<OverlapRow> Overlaps { get; } = [];
    public ObservableCollection<UsageRow> Usage { get; } = [];
    public ObservableCollection<FreeRangeRow> FreeRanges { get; } = [];
    public ObservableCollection<ConflictRow> Conflicts { get; } = [];

    public async void Refresh(bool force = false)
    {
        var snap = main.Snapshot;
        if (!force && ReferenceEquals(snap, _loadedFor)) return;
        _loadedFor = snap;
        HasSnapshot = snap is not null;
        Overlaps.Clear(); Usage.Clear(); FreeRanges.Clear(); Conflicts.Clear(); CheckResult = ""; CheckKind = ""; NoFreeRanges = false;
        var planner = main.IpPlanner();
        if (planner is null) { Headline = "Open or scan a snapshot to plan address space."; return; }

        // The address maths runs on a worker thread so the window stays responsive.
        (List<AddressOverlap> overlaps, List<SubnetUsage> usage, List<FreeRange> free) data;
        try { data = await Task.Run(() => (planner.Overlaps(), planner.Usage(), planner.FreeRanges())); }
        catch (Exception ex) { Headline = $"Could not work out address space: {ex.Message}"; return; }
        if (!ReferenceEquals(main.Snapshot, snap)) return;   // a newer snapshot opened while this ran
        foreach (var o in data.overlaps) Overlaps.Add(new OverlapRow(o.A, o.APrefix, o.B, o.BPrefix, o.Kind, o.Breaks, o.Why));
        foreach (var u in data.usage.OrderByDescending(u => u.Percent))
            Usage.Add(new UsageRow(u.Subnet, u.Vnet, u.SubscriptionName, u.Prefix, u.Usable, u.Used, u.Free, u.Percent, u.Evidence.ToString(), u.SubnetId));
        foreach (var f in data.free) FreeRanges.Add(new FreeRangeRow(f.Vnet, f.VnetPrefix, f.Prefix, f.Addresses));

        NoFreeRanges = FreeRanges.Count == 0;
        int breaks = Overlaps.Count(o => o.Breaks), full = Usage.Count(u => u.Percent >= 90);
        OverlapsTitle = Overlaps.Count == 0 ? "Overlapping ranges: none" : $"Overlapping ranges ({Overlaps.Count})";
        Headline = $"{Plural(Overlaps.Count, "overlap")}{(breaks > 0 ? $", {breaks} breaking routing" : "")} · "
                 + $"{Plural(full, "subnet")} 90% full or more · {Plural(FreeRanges.Count, "free range")}";
    }

    /// <summary>Checks a proposed prefix against every range the snapshot can see.</summary>
    public async Task CheckAsync()
    {
        Conflicts.Clear();
        var planner = main.IpPlanner();
        if (planner is null) { CheckKind = "Error"; CheckResult = "Open or scan a snapshot first."; return; }
        var text = Proposed.Trim();
        if (text.Length == 0) { CheckKind = "Error"; CheckResult = "Enter a prefix, such as 10.40.0.0/16."; return; }
        try
        {
            var list = await Task.Run(() => planner.Check(text));
            foreach (var c in list) Conflicts.Add(new ConflictRow(c.Kind, c.Name, c.Prefix, c.ResourceId));
            CheckKind = list.Count == 0 ? "Free" : "Conflict";
            CheckResult = list.Count == 0
                ? $"{text} is free everywhere this snapshot can see: VNets, subnets, on-premises and peered ranges."
                : $"{text} overlaps {Plural(list.Count, "range")}.";
        }
        catch (ArgumentException ex) { CheckKind = "Error"; CheckResult = ex.Message; }
    }

    private static string Plural(int n, string word) => $"{n} {word}{(n == 1 ? "" : "s")}";
}
