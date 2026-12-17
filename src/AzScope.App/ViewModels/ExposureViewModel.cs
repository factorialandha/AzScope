using System.Collections.ObjectModel;
using AzScope.Core.Analysis;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.ViewModels;

/// <summary>One inbound path in the Internet exposure table.</summary>
public sealed record ExposureRow(string Risk, string Kind, string Entry, string PublicIp, string Target, string TargetPrefix,
    string Ports, string InFront, string NsgRule, string Evidence, bool Confirmed, bool Unfiltered, string Why,
    IReadOnlyList<ReachHopRow> Hops, string? EntryResourceId, string? TargetResourceId, ExposureKind KindValue = ExposureKind.InstancePublicIp,
    string IdentityRoles = "", string Defender = "")
{
    public string Filter => Unfiltered ? "NSG only" : InFront;
    /// <summary>PaaS, web app, AKS, API Management and Front Door entry points aren't drawn on the network diagram, so they have no "show on diagram".</summary>
    public bool OnDiagram => KindValue is ExposureKind.InstancePublicIp or ExposureKind.LoadBalancer or ExposureKind.AppGateway or ExposureKind.FirewallDnat;

    public static ExposureRow From(ExposureEntry e) => new(
        e.Risk.ToString(), KindText(e.Kind), e.Entry, e.PublicIp, e.Target, e.TargetPrefix, e.Ports, e.InFront, e.NsgRule,
        e.Evidence.ToString(), e.Evidence == Core.Analysis.Evidence.Confirmed, e.Unfiltered, e.Why,
        ReachHopRow.FromHops(e.Hops), e.EntryResourceId, e.TargetResourceId, e.Kind, e.IdentityRoles ?? "", e.DefenderText);

    public static string KindText(ExposureKind k) => k switch
    {
        ExposureKind.InstancePublicIp => "VM public IP",
        ExposureKind.LoadBalancer => "Load balancer",
        ExposureKind.AppGateway => "Application Gateway",
        ExposureKind.FirewallDnat => "Firewall DNAT",
        ExposureKind.PaasPublic => "PaaS public endpoint",
        ExposureKind.WebApp => "Web app",
        ExposureKind.AksApiServer => "AKS API server",
        ExposureKind.ApiManagement => "API Management",
        ExposureKind.FrontDoor => "Front Door",
        _ => k.ToString(),
    };
}

/// <summary>
/// The Internet exposure tab (F2): every inbound path from the internet in the open snapshot, riskiest first,
/// with the hops of the selected path. Snapshot only: it never calls Azure.
/// </summary>
public sealed partial class ExposureViewModel(MainViewModel main) : ObservableObject
{
    private List<ExposureRow> _all = [];
    private object? _loadedFor;

    [ObservableProperty] private bool _hasSnapshot;
    [ObservableProperty] private string _headline = "Open or scan a snapshot to see what the internet can reach.";
    [ObservableProperty] private int _highCount;
    [ObservableProperty] private int _unfilteredCount;
    [ObservableProperty] private int _totalCount;
    [ObservableProperty] private bool _onlyUnfiltered;
    [ObservableProperty] private ExposureRow? _selected;
    [ObservableProperty] private string _emptyText = "Open or scan a snapshot to see what the internet can reach.";

    public ObservableCollection<ExposureRow> Rows { get; } = [];
    /// <summary>The ways in that end in the subnet selected on the diagram, for the diagram's side panel.</summary>
    public ObservableCollection<ExposureRow> ForSubnet { get; } = [];
    public bool HasForSubnet => ForSubnet.Count > 0;
    public ObservableCollection<string> Notes { get; } = [];
    public bool HasNotes => Notes.Count > 0;
    public bool HasSelection => Selected is not null;

    partial void OnSelectedChanged(ExposureRow? value) => OnPropertyChanged(nameof(HasSelection));
    partial void OnOnlyUnfilteredChanged(bool value) => ApplyFilter();

    /// <summary>Recomputes when a different snapshot is open; a redraw of the same one keeps the list and selection.</summary>
    /// The analysis runs on a worker thread so the window stays responsive; only the results are applied here.
    public async void Refresh(bool force = false)
    {
        var snap = main.Snapshot;
        if (!force && ReferenceEquals(snap, _loadedFor)) return;
        _loadedFor = snap;
        HasSnapshot = snap is not null;
        List<ExposureEntry> entries; List<string> notes;
        try { (entries, notes) = await Task.Run(main.InternetExposureWithNotes); }
        catch (Exception ex) { Headline = $"Could not work out internet exposure: {ex.Message}"; return; }
        if (!ReferenceEquals(main.Snapshot, snap)) return;   // a newer snapshot opened while this ran
        _all = entries.Select(ExposureRow.From).ToList();
        TotalCount = _all.Count;
        HighCount = entries.Count(e => e.Risk == ExposureRisk.High);
        UnfilteredCount = entries.Count(e => e.Unfiltered);
        Headline = snap is null ? "Open or scan a snapshot to see what the internet can reach." : ExposureAnalyzer.Summary(entries);
        Notes.Clear();
        foreach (var n in notes) Notes.Add(n);
        OnPropertyChanged(nameof(HasNotes));
        ApplyFilter();
        ShowFor(main.SelectedSubnet?.Id);
        // Findings on these resources (and their subnets) sort first on the Findings view.
        var ids = new List<string>();
        foreach (var e in entries)
            foreach (var id in new[] { e.EntryResourceId, e.TargetResourceId })
            {
                if (id is null) continue;
                ids.Add(id);
                var cut = id.IndexOf("/ipConfigurations/", StringComparison.OrdinalIgnoreCase);
                var owner = cut > 0 ? id[..cut] : id;
                ids.Add(owner);
                if (main.SubnetIdOf(owner) is { } subnet) ids.Add(subnet);
            }
        main.SetExposed(ids);
    }

    /// <summary>Lists the ways in whose target sits in this subnet (its NICs, IP configurations or the subnet itself).</summary>
    public void ShowFor(string? subnetId)
    {
        ForSubnet.Clear();
        if (subnetId is not null)
            foreach (var r in _all.Where(r => InSubnet(r.TargetResourceId, subnetId))) ForSubnet.Add(r);
        OnPropertyChanged(nameof(HasForSubnet));
    }

    private bool InSubnet(string? id, string subnetId)
    {
        if (id is null) return false;
        if (id.StartsWith(subnetId, StringComparison.OrdinalIgnoreCase)) return true;
        var cut = id.IndexOf("/ipConfigurations/", StringComparison.OrdinalIgnoreCase);
        if (cut > 0) id = id[..cut];
        return string.Equals(main.SubnetIdOf(id), subnetId, StringComparison.OrdinalIgnoreCase);
    }

    private void ApplyFilter()
    {
        var keep = Selected;
        Rows.Clear();
        foreach (var r in _all.Where(r => !OnlyUnfiltered || r.Unfiltered)) Rows.Add(r);
        Selected = keep is not null && Rows.Contains(keep) ? keep : Rows.FirstOrDefault();
        EmptyText = Rows.Count > 0 ? ""
            : main.Snapshot is null ? "Open or scan a snapshot to see what the internet can reach."
            : _all.Count > 0 ? "Every inbound path has a firewall or WAF in front. Clear the filter to see them."
            : "No inbound paths from the internet in this snapshot.";
    }

    /// <summary>Plain text of the visible rows, for pasting into a ticket.</summary>
    public string AsText()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine(Headline);
        foreach (var r in Rows)
            sb.AppendLine($"[{r.Risk}] {r.Kind} {r.Entry} {r.PublicIp} → {r.Target} ports {r.Ports} · in front: {r.Filter} · NSG: {r.NsgRule} ({r.Evidence}). {r.Why}");
        if (Notes.Count > 0) { sb.AppendLine().AppendLine("Not exposed:"); foreach (var n in Notes) sb.AppendLine($"- {n}"); }
        return sb.ToString();
    }
}
