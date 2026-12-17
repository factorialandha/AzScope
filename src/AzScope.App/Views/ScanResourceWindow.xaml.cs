using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using AzScope.App.Services;
using AzScope.App.ViewModels;
using AzScope.Core.Auth;

namespace AzScope.App.Views;

/// <summary>
/// "Scan resource access": which subscriptions to read Azure role assignments for. Every one the sign-in sees, a chosen
/// few, or everything under one management group. It only picks the scope; the read itself is MainViewModel.ScanResourceAccessAsync.
/// </summary>
public partial class ScanResourceWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly List<SubscriptionPick> _all = [];
    private readonly ObservableCollection<SubscriptionPick> _shown = [];
    private readonly CancellationTokenSource _closing = new();

    /// <summary>Set when Scan is pressed: chosen subscription IDs (empty for every one), or a management group.</summary>
    public IReadOnlyCollection<string> SubscriptionIds { get; private set; } = [];
    public string? ManagementGroup { get; private set; }
    /// <summary>Set when the person asked to save the offline script instead.</summary>
    public bool SaveScript { get; private set; }

    public ScanResourceWindow(MainViewModel vm)
    {
        _vm = vm;
        InitializeComponent();
        SourceInitialized += (_, _) => ThemeManager.ApplyTitleBar(this);
        SubList.ItemsSource = _shown;
        AllRadio.IsChecked = true;
        Loaded += (_, _) => AllRadio.Focus();
        Closed += (_, _) => { _closing.Cancel(); _closing.Dispose(); };   // closing stops a sign-in or list still running
    }

    private void Scope_Changed(object sender, RoutedEventArgs e)
    {
        if (ChoosePanel is null || MgBox is null) return;
        ChoosePanel.IsEnabled = ChooseRadio.IsChecked == true;
        MgBox.IsEnabled = MgRadio.IsChecked == true;
        if (MgRadio.IsChecked == true) MgBox.Focus();
        if (ChooseRadio.IsChecked == true && _all.Count == 0) Load_Click(sender, e);
    }

    private async void Load_Click(object sender, RoutedEventArgs e)
    {
        ShowError(null);
        LoadButton.IsEnabled = false;
        ListHint.Text = "Signing in and listing subscriptions…";
        try
        {
            var settings = await Task.Run(Settings.Load);
            var subs = await _vm.ListSubscriptionsAsync(new AuthOptions { Mode = settings.AuthMode, TenantId = settings.TenantId }, _closing.Token);
            _all.Clear();
            _all.AddRange(subs.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).Select(s => new SubscriptionPick(s)));
            ApplyFilter();
            UpdateCount();
            SearchBox.Focus();
        }
        catch (OperationCanceledException) { return; }
        catch (ObjectDisposedException) { return; }
        catch (Exception ex)
        {
            ListHint.Text = "Load the list, then tick the subscriptions to read.";
            ShowError($"Could not list subscriptions: {DelegatedCredential.CleanMessage(ex.Message)}");
        }
        finally { if (IsLoaded) LoadButton.IsEnabled = true; }
    }

    private void Search_Changed(object sender, TextChangedEventArgs e) => ApplyFilter();
    private void Pick_Changed(object sender, RoutedEventArgs e) => UpdateCount();

    private void ApplyFilter()
    {
        var q = SearchBox.Text.Trim();
        _shown.Clear();
        foreach (var s in _all)
            if (q.Length == 0 || s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || s.Id.Contains(q, StringComparison.OrdinalIgnoreCase))
                _shown.Add(s);
    }

    private void UpdateCount() => ListHint.Text = _all.Count == 0
        ? "No subscriptions are visible to you. If your Reader role is PIM-eligible, activate it, then load the list again."
        : $"{_all.Count(s => s.Selected)} of {_all.Count} chosen. Type to search.";

    private void Start_Click(object sender, RoutedEventArgs e)
    {
        if (ChooseRadio.IsChecked == true)
        {
            var picked = _all.Where(s => s.Selected).Select(s => s.Id).ToList();
            if (picked.Count == 0) { ShowError("Tick at least one subscription, or choose Every subscription I can see."); SearchBox.Focus(); return; }
            SubscriptionIds = picked;
        }
        else if (MgRadio.IsChecked == true)
        {
            var mg = MgBox.Text.Trim();
            if (mg.Length == 0) { ShowError("Enter the management group's ID, not its display name. The portal shows it on the management group's Overview."); MgBox.Focus(); return; }
            ManagementGroup = mg;
        }
        DialogResult = true;
    }

    private void SaveScript_Click(object sender, RoutedEventArgs e)
    {
        SaveScript = true;
        DialogResult = false;
    }

    private void ShowError(string? message)
    {
        ErrorText.Text = message ?? "";
        ErrorText.Visibility = message is null ? Visibility.Collapsed : Visibility.Visible;
    }
}
