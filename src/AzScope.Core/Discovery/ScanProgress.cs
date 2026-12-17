namespace AzScope.Core.Discovery;

/// <summary>The stages of a scan, in the order they run. An offline import runs the same stages against a recording.</summary>
public enum ScanStage { Scope, Permissions, Inventory, Details, References, EffectiveState, Analysis, Done }

/// <summary>
/// Where a scan is, for a progress bar: "Step 3 of 6 · Reading network resources · 2 of 4 tenants", and a percentage.
/// Done and Total count the items in the current stage when they are known (0 and 0 when they are not).
/// </summary>
public sealed record ScanProgress(ScanStage Stage, int StepNumber, int StepCount, string StageName, string Detail, int Done, int Total, double Percent)
{
    public string StepText => Stage == ScanStage.Done ? "Done" : $"Step {StepNumber} of {StepCount} · {StageName}";
    public string CountText => Total > 0 ? $"{Done} of {Total}" : "";
}

/// <summary>
/// Turns stage updates into <see cref="ScanProgress"/>. Each stage has a rough weight (Resource Graph and effective
/// state take longest), so the percentage moves at about the speed of the scan. It never goes backwards.
/// </summary>
public sealed class ScanProgressTracker(bool effectiveState, IProgress<ScanProgress>? sink)
{
    private static readonly Dictionary<ScanStage, (string Name, double Weight)> Info = new()
    {
        [ScanStage.Scope] = ("Finding subscriptions", 5),
        [ScanStage.Permissions] = ("Checking permissions", 10),
        [ScanStage.Inventory] = ("Reading network resources", 35),
        [ScanStage.Details] = ("Reading firewall policies and hubs", 15),
        [ScanStage.References] = ("Checking references outside the scope", 5),
        [ScanStage.EffectiveState] = ("Reading effective routes and NSG rules", 40),
        [ScanStage.Analysis] = ("Classifying paths", 5),
    };

    private readonly List<ScanStage> _stages = Info.Keys.Where(s => effectiveState || s != ScanStage.EffectiveState).ToList();
    private readonly object _gate = new();
    private double _last;

    public void Report(ScanStage stage, string detail = "", int done = 0, int total = 0)
    {
        if (sink is null) return;
        ScanProgress p;
        lock (_gate)
        {
            if (stage == ScanStage.Done)
            {
                _last = 100;
                p = new(stage, _stages.Count, _stages.Count, "Done", detail, 0, 0, 100);
            }
            else
            {
                int i = _stages.IndexOf(stage);
                if (i < 0) return;
                double all = _stages.Sum(s => Info[s].Weight);
                double before = _stages.Take(i).Sum(s => Info[s].Weight);
                double part = total > 0 ? Math.Clamp((double)done / total, 0, 1) : 0;
                _last = Math.Max(_last, Math.Round(100 * (before + Info[stage].Weight * part) / all, 1));
                p = new(stage, i + 1, _stages.Count, Info[stage].Name, detail, done, total, _last);
            }
        }
        sink.Report(p);
    }
}
