using System.Collections.ObjectModel;
using AzScope.Core.Analysis;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.ViewModels;

/// <summary>One hop as shown in the Reachability tab.</summary>
public sealed record ReachHopRow(string Number, string Title, string Detail, string Reference, string Verdict, string VerdictKind,
    string Evidence, bool Confirmed, string? ResourceId)
{
    public bool HasReference => Reference.Length > 0;
    public bool CanShow => ResourceId is not null;

    /// <summary>Numbers the hops from 1, as both the Reachability and Internet exposure tabs show them.</summary>
    public static IReadOnlyList<ReachHopRow> FromHops(IEnumerable<ReachHop> hops) =>
        hops.Select((h, i) => new ReachHopRow((i + 1).ToString(), h.Title, h.Detail, h.Reference, h.Verdict.ToString(), h.Verdict.ToString(),
            h.Evidence.ToString(), h.Evidence == Core.Analysis.Evidence.Confirmed, h.ResourceId)).ToList();
}

/// <summary>
/// The Reachability tab (F1): pick a source subnet and a destination, then read the hops with their verdicts
/// and whether each was confirmed from effective state or inferred from configuration. Snapshot only:
/// <see cref="MainViewModel.CheckReachability"/> never calls Azure.
/// </summary>
public sealed partial class ReachabilityViewModel(MainViewModel main) : ObservableObject
{
    public static IReadOnlyList<string> Protocols { get; } = ["TCP", "UDP", "ICMP", "Any"];

    [ObservableProperty] private SubnetItem? _source;
    [ObservableProperty] private string _sourceIp = "";
    [ObservableProperty] private string _destination = "Internet";
    [ObservableProperty] private string _protocol = "TCP";
    [ObservableProperty] private string _port = "443";

    [ObservableProperty] private bool _hasResult;
    [ObservableProperty] private string _verdictText = "";
    [ObservableProperty] private string _verdictKind = "";
    [ObservableProperty] private string _headline = "";
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private string _evidenceSummary = "";
    [ObservableProperty] private string _error = "";
    /// <summary>What Network Watcher said about the last checked flow (G16), or empty.</summary>
    [ObservableProperty] private string _watcherText = "";
    [ObservableProperty] private bool _isConfirming;
    private ReachQuery? _lastQuery;
    /// <summary>Cancels the Network Watcher check in flight; null when none is running.</summary>
    private CancellationTokenSource? _confirmCts;

    public ObservableCollection<ReachHopRow> Hops { get; } = [];

    private int _revision;

    private void Invalidate()
    {
        StopConfirm();
        _revision++;
        HasResult = false;
        _lastQuery = null;
        WatcherText = "";
        Hops.Clear();
        Error = "";
    }

    partial void OnSourceChanged(SubnetItem? value) => Invalidate();
    partial void OnSourceIpChanged(string value) => Invalidate();
    partial void OnDestinationChanged(string value) => Invalidate();
    partial void OnProtocolChanged(string value) => Invalidate();
    partial void OnPortChanged(string value) => Invalidate();

    public async Task CheckAsync()
    {
        Invalidate();
        var revision = _revision;
        if (Source is null) { Error = "Pick a source subnet."; return; }
        if (string.IsNullOrWhiteSpace(Destination)) { Error = "Enter a destination IP, or Internet."; return; }
        int port = 0;
        if (Protocol is "TCP" or "UDP" && (!int.TryParse(Port.Trim(), out port) || port is < 1 or > 65535))
        { Error = "Enter a port from 1 to 65535."; return; }

        var query = new ReachQuery(Source.Id, Destination.Trim(), Protocol, port, string.IsNullOrWhiteSpace(SourceIp) ? null : SourceIp.Trim());
        var result = await Task.Run(() => main.CheckReachability(query));
        if (revision != _revision) return;
        if (result is null) { Error = "Open or scan a snapshot first."; return; }

        _lastQuery = query;
        VerdictText = result.VerdictText;
        VerdictKind = result.Verdict.ToString();
        Headline = result.Headline;
        Summary = result.Summary;
        EvidenceSummary = result.Hops.Count > 0 ? result.EvidenceSummary : "";
        Hops.Clear();
        foreach (var h in ReachHopRow.FromHops(result.Hops)) Hops.Add(h);
        HasResult = true;
    }

    /// <summary>
    /// Asks Network Watcher about the last checked flow. Calls Azure (read-only diagnostics), so only on request.
    /// A check can take minutes; <see cref="CancelConfirm"/> stops it, and so does a new flow check.
    /// </summary>
    public async Task ConfirmAsync()
    {
        if (_lastQuery is not { } query || IsConfirming) return;
        var revision = _revision;
        var cts = new CancellationTokenSource();
        _confirmCts = cts;
        IsConfirming = true;
        WatcherText = "Asking Network Watcher (can take a few minutes)…";
        try
        {
            var confirmation = await main.ConfirmWithNetworkWatcherAsync(query, cts.Token);
            // A cancelled check has already handed the tab back (StopConfirm); only the live one writes its answer.
            if (ReferenceEquals(_confirmCts, cts) && revision == _revision) WatcherText = confirmation;
        }
        finally
        {
            if (ReferenceEquals(_confirmCts, cts)) { _confirmCts = null; IsConfirming = false; }
            cts.Dispose();
        }
    }

    /// <summary>Stops the Network Watcher check in flight. Azure may finish the diagnostic on its side; its answer is dropped.</summary>
    public void CancelConfirm()
    {
        if (!StopConfirm()) return;
        WatcherText = "Network Watcher check cancelled.";
    }

    private bool StopConfirm()
    {
        if (_confirmCts is not { } cts) return false;
        _confirmCts = null;
        IsConfirming = false;
        try { cts.Cancel(); } catch (ObjectDisposedException) { }
        return true;
    }

    /// <summary>Plain-text copy of the result, for pasting into a ticket.</summary>
    public string AsText()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"{VerdictText}: {Headline}");
        if (EvidenceSummary.Length > 0) sb.AppendLine(EvidenceSummary);
        foreach (var h in Hops)
            sb.AppendLine($"{h.Number}. {h.Title} [{h.Verdict}, {h.Evidence}] {h.Detail}{(h.HasReference ? $" ({h.Reference})" : "")}");
        if (Summary.Length > 0) sb.AppendLine().AppendLine(Summary);
        if (WatcherText.Length > 0) sb.AppendLine().AppendLine(WatcherText);
        return sb.ToString();
    }

    /// <summary>A new snapshot invalidates the last result.</summary>
    public void Reset()
    {
        Invalidate();
        if (Source is not null && !main.Subnets.Contains(Source)) Source = null;
    }
}
