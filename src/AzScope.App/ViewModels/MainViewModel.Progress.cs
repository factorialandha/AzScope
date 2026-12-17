using AzScope.Core.Discovery;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.ViewModels;

/// <summary>
/// The scan progress panel under the top bar: step n of m, what is being read, and a percentage. Used by live scans
/// and offline imports. <see cref="BeginScanProgress"/> must run on the UI thread: it creates the
/// <see cref="Progress{T}"/>, which posts every update back to that thread, so worker threads never touch the view.
/// </summary>
public sealed partial class MainViewModel
{
    [ObservableProperty] private bool _showScanProgress;
    [ObservableProperty] private bool _scanIndeterminate;
    [ObservableProperty] private string _scanStep = "";
    [ObservableProperty] private string _scanDetail = "";
    [ObservableProperty] private string _scanCount = "";
    [ObservableProperty] private double _scanPercent;
    [ObservableProperty] private string _scanPercentText = "";

    /// <summary>Shows the panel and returns the sink to hand to the scan. Call on the UI thread.</summary>
    public IProgress<ScanProgress> BeginScanProgress(string firstStep)
    {
        ScanStep = firstStep;
        ScanDetail = "";
        ScanCount = "";
        ScanPercent = 0;
        ScanPercentText = "";
        ScanIndeterminate = true;   // until the first step arrives
        ShowScanProgress = true;
        return new Progress<ScanProgress>(p =>
        {
            if (!ShowScanProgress) return;   // a late update after the scan ended
            ScanIndeterminate = false;
            ScanStep = p.StepText;
            ScanDetail = p.Detail;
            ScanCount = p.CountText;
            ScanPercent = p.Percent;
            ScanPercentText = $"{p.Percent:0}%";
        });
    }

    public void EndScanProgress() => ShowScanProgress = false;
}
