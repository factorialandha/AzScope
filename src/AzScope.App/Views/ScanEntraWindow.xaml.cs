using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using AzScope.App.Services;
using AzScope.App.ViewModels;
using AzScope.Core.Access;
using AzScope.Core.Auth;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.Views;

/// <summary>A tenant in Scan Entra's list, ticked to be scanned.</summary>
public sealed partial class TenantPick(TenantInfo tenant, string detail) : ObservableObject
{
    public TenantInfo Tenant { get; } = tenant;
    public string Label => Tenant.Label;
    public string Detail { get; } = detail;
    [ObservableProperty] private bool _selected;
}

/// <summary>
/// "Scan Entra": which tenants to read. The tenants the sign-in belongs to are listed (ARM GET /tenants); others can be
/// added by id or domain. It only picks; the reads are MainViewModel.ScanEntraAsync.
/// </summary>
public partial class ScanEntraWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly List<TenantPick> _all = [];
    private readonly ObservableCollection<TenantPick> _shown = [];
    private readonly CancellationTokenSource _closing = new();

    /// <summary>Set when Scan is pressed: the tenants to read, in list order. Empty means the sign-in's own tenant.</summary>
    public IReadOnlyList<TenantInfo> Tenants { get; private set; } = [];
    public bool SaveScript { get; private set; }

    public ScanEntraWindow(MainViewModel vm)
    {
        _vm = vm;
        InitializeComponent();
        SourceInitialized += (_, _) => ThemeManager.ApplyTitleBar(this);
        TenantList.ItemsSource = _shown;
        Loaded += (_, _) => Load_Click(this, new RoutedEventArgs());
        Closed += (_, _) => { _closing.Cancel(); _closing.Dispose(); };
    }

    private async void Load_Click(object sender, RoutedEventArgs e)
    {
        ShowError(null);
        LoadButton.IsEnabled = false;
        StartButton.IsEnabled = false;   // a click before the list arrives would scan only the default tenant
        ListHint.Text = "Signing in and listing the tenants your account belongs to…";
        try
        {
            var settings = await Task.Run(Settings.Load);
            var tenants = await _vm.ListTenantsAsync(new AuthOptions { Mode = settings.AuthMode, TenantId = settings.TenantId }, _closing.Token);
            var ticked = _all.Where(p => p.Selected).Select(p => p.Tenant.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            // Tick the tenant on screen, else the default one, else the first, so one click scans what you'd expect.
            var active = _vm.ActiveTenant?.TenantId ?? _vm.DefaultTenantId;
            if (ticked.Count == 0) ticked.Add(tenants.FirstOrDefault(t => t.Id.Equals(active, StringComparison.OrdinalIgnoreCase))?.Id ?? tenants.FirstOrDefault()?.Id ?? "");
            var added = _all.Where(p => !tenants.Any(t => t.Id.Equals(p.Tenant.Id, StringComparison.OrdinalIgnoreCase))).ToList();   // typed by hand
            _all.Clear();
            foreach (var t in tenants) _all.Add(new TenantPick(t, Detail(t)) { Selected = ticked.Contains(t.Id) });
            _all.AddRange(added);
            ApplyFilter();
            UpdateCount();
            SearchBox.Focus();
        }
        catch (OperationCanceledException) { return; }
        catch (ObjectDisposedException) { return; }
        catch (Exception ex)
        {
            ListHint.Text = "The list couldn't be loaded. Add a tenant by ID or domain below, or load the list again.";
            ShowError($"Could not list tenants: {DelegatedCredential.CleanMessage(ex.Message)}");
        }
        finally { if (IsLoaded) { LoadButton.IsEnabled = true; StartButton.IsEnabled = true; } }
    }

    private string Detail(TenantInfo t)
    {
        var scanned = _vm.IdentityTenants.Any(i => i.TenantId.Equals(t.Id, StringComparison.OrdinalIgnoreCase));
        return $"{t.Id}{(scanned ? " · already open this session" : "")}";
    }

    private void Add_Click(object sender, RoutedEventArgs e)
    {
        ShowError(null);
        if (AzureTenants.Normalize(AddBox.Text) is not { } id)
        {
            ShowError("Enter a tenant ID (a GUID) or a domain such as contoso.onmicrosoft.com.");
            AddBox.Focus();
            return;
        }
        var pick = _all.FirstOrDefault(p => p.Tenant.Id.Equals(id, StringComparison.OrdinalIgnoreCase) || p.Tenant.Domain.Equals(id, StringComparison.OrdinalIgnoreCase));
        if (pick is null)
        {
            pick = new TenantPick(new TenantInfo(id, "", Guid.TryParse(id, out _) ? "" : id), "Added by hand");
            _all.Add(pick);
        }
        pick.Selected = true;
        AddBox.Clear();
        ApplyFilter();
        UpdateCount();
    }

    private void AddBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;   // Enter adds the tenant rather than starting the scan
        Add_Click(sender, e);
    }

    private void Search_Changed(object sender, TextChangedEventArgs e) => ApplyFilter();
    private void Pick_Changed(object sender, RoutedEventArgs e) => UpdateCount();

    private void ApplyFilter()
    {
        var q = SearchBox.Text.Trim();
        _shown.Clear();
        foreach (var p in _all)
            if (q.Length == 0 || p.Label.Contains(q, StringComparison.OrdinalIgnoreCase) || p.Tenant.Id.Contains(q, StringComparison.OrdinalIgnoreCase)
                || (p.Tenant.Domain ?? "").Contains(q, StringComparison.OrdinalIgnoreCase))
                _shown.Add(p);
    }

    private void UpdateCount() => ListHint.Text = _all.Count == 0
        ? "No tenants were listed. Add one by ID or domain below."
        : $"{_all.Count(p => p.Selected)} of {_all.Count} ticked. Each is read in turn.";

    private void Start_Click(object sender, RoutedEventArgs e)
    {
        var picked = _all.Where(p => p.Selected).Select(p => p.Tenant).ToList();
        if (picked.Count == 0 && _all.Count > 0) { ShowError("Tick at least one tenant."); TenantList.Focus(); return; }
        Tenants = picked;   // nothing listed or added: the sign-in's own tenant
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
