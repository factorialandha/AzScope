using System.Collections.ObjectModel;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using Azure.Identity;
using AzScope.App.Services;
using AzScope.App.ViewModels;
using AzScope.Core.Auth;
using AzScope.Core.Discovery;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.Views;

public sealed partial class SubscriptionPick(SubscriptionChoice choice) : ObservableObject
{
    public string Id => choice.Id;
    public string Name => choice.Name;
    public string TenantId => choice.TenantId;
    public string Detail => choice.IsLighthouse
        ? $"{choice.Id} · tenant {choice.TenantId} · via Lighthouse from {choice.ListedVia}"
        : $"{choice.Id} · tenant {choice.TenantId}";
    [ObservableProperty] private bool _selected;
}

public partial class ScanWindow : Window
{
    private static readonly Regex Guid = new("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$");
    private readonly MainViewModel _vm;
    private readonly Settings _settings = Settings.Load();
    private readonly List<SubscriptionPick> _all = [];
    private CancellationTokenSource? _loading;
    private List<string> SelectedIds => ChooseRadio.IsChecked == true
        ? _all.Where(s => s.Selected).Select(s => s.Id).ToList() : [];
    private readonly ObservableCollection<SubscriptionPick> _shown = [];

    /// <summary>The network scan to run, or null when Network isn't ticked.</summary>
    public ScanRequest? Request { get; private set; }
    /// <summary>The sign-in chosen here, for the resource access and Entra reads too.</summary>
    public AuthOptions? Auth { get; private set; }
    public bool ReadAccess { get; private set; }
    public bool ReadEntra { get; private set; }
    /// <summary>The subscriptions the resource access read covers: one, chosen ones, or none for every one the sign-in sees.</summary>
    public string? SingleSubscription { get; private set; }
    public IReadOnlyCollection<string> SubscriptionIds { get; private set; } = [];
    /// <summary>Set when the person asked for a scope this dialog doesn't offer: "mg" or "tenants".</summary>
    public string? Alternative { get; private set; }
    /// <summary>Set when the person asked to import an offline collection zip from the Collect offline steps.</summary>
    public bool ImportRequested { get; private set; }

    private bool Offline => ModeOffline?.IsChecked == true;

    public ScanWindow(MainViewModel vm, AppSection page = AppSection.Network)
    {
        _vm = vm;
        InitializeComponent();
        // Tick the page on screen, so one click scans what you'd expect.
        NetworkCheck.IsChecked = page == AppSection.Network;
        AccessCheck.IsChecked = page == AppSection.Resource;
        EntraCheck.IsChecked = page == AppSection.Entra;
        SourceInitialized += (_, _) => ThemeManager.ApplyTitleBar(this);

        AuthCombo.ItemsSource = Enum.GetValues<AuthMode>().Select(m => new { Mode = m, Label = Label(m) }).ToList();
        AuthCombo.SelectedValue = _settings.AuthMode;
        TenantBox.Text = _settings.TenantId ?? "";
        SubscriptionBox.Text = _settings.LastSubscriptionId ?? "";
        EffectiveCheck.IsChecked = _settings.IncludeEffectiveState;
        FollowCheck.IsChecked = _settings.FollowReferences;
        SubList.ItemsSource = _shown;
        SingleRadio.IsChecked = true;
        LimitsList.ItemsSource = MainViewModel.CollectionLimits;
        Closed += (_, _) => _loading?.Cancel();
        AuthCombo.SelectionChanged += (_, _) => ClearSubscriptions();
        TenantBox.TextChanged += (_, _) => ClearSubscriptions();
        Loaded += (_, _) => { What_Changed(this, e: new RoutedEventArgs()); SubscriptionBox.Focus(); };
    }

    private static string Label(AuthMode m) => m switch
    {
        AuthMode.Auto => "Automatic (az login, then Azure PowerShell, then browser)",
        AuthMode.AzureCli => "Azure CLI (az login)",
        AuthMode.AzurePowerShell => "Azure PowerShell (Connect-AzAccount)",
        AuthMode.InteractiveBrowser => "Browser sign-in",
        AuthMode.DeviceCode => "Device code (sign in on another device)",
        _ => m.ToString(),
    };

    private AuthMode Mode => AuthCombo.SelectedValue is AuthMode m ? m : AuthMode.Auto;
    private string? Tenant => string.IsNullOrWhiteSpace(TenantBox.Text) ? null : TenantBox.Text.Trim();

    private AuthOptions BuildAuth(Func<DeviceCodeInfo, CancellationToken, Task> deviceCode) => new()
    {
        Mode = Mode,
        TenantId = Tenant,
        ClientId = string.IsNullOrWhiteSpace(_settings.PublicClientId) ? AuthOptions.AzureCliClientId : _settings.PublicClientId!,
        DeviceCodeCallback = deviceCode,
    };

    private bool Network => NetworkCheck.IsChecked == true;
    private bool NeedsSubscriptions => Network || AccessCheck.IsChecked == true;

    // Subscriptions matter to Network and Resource access only; the network options to Network only.
    private void What_Changed(object sender, RoutedEventArgs e)
    {
        if (SubscriptionSection is null || NetworkOptions is null || StartButton is null) return;
        // The offline script is the network collection, so its scope and options always apply.
        SubscriptionSection.IsEnabled = Offline || NeedsSubscriptions;
        NetworkOptions.IsEnabled = Offline || Network;
        StartButton.IsEnabled = _loading is null && (NeedsSubscriptions || EntraCheck.IsChecked == true);
    }

    private void MgScan_Click(object sender, RoutedEventArgs e) { Alternative = "mg"; DialogResult = false; }
    private void TenantsScan_Click(object sender, RoutedEventArgs e) { Alternative = "tenants"; DialogResult = false; }

    private void Scope_Changed(object sender, RoutedEventArgs e)
    {
        if (SubscriptionBox is null || ChoosePanel is null) return;
        bool single = SingleRadio.IsChecked == true;
        // Only the chosen option's field shows under the row of choices.
        SubscriptionBox.Visibility = SubscriptionHint.Visibility = single ? Visibility.Visible : Visibility.Collapsed;
        ChoosePanel.Visibility = ChooseRadio.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    // Scan now or Collect offline. Both share the subscriptions and network options.
    private void Mode_Changed(object sender, RoutedEventArgs e)
    {
        if (NowPanel is null || OfflinePanel is null || StartButton is null || ModeText is null) return;
        bool offline = Offline;
        if (offline && Review.Visibility == Visibility.Visible) Back_Click(this, e);
        NowPanel.Visibility = LinksPanel.Visibility = offline ? Visibility.Collapsed : Visibility.Visible;
        OfflinePanel.Visibility = offline ? Visibility.Visible : Visibility.Collapsed;
        StartButton.Visibility = offline ? Visibility.Collapsed : Visibility.Visible;
        CancelButton.Content = offline ? "Close" : "Cancel";
        Heading.Text = offline ? "Collect offline" : "New scan · 1 of 2";
        ModeText.Text = offline
            ? "Nothing connects to Azure from this PC. Choose the scope, save a read-only Azure CLI script, run it where you can sign in, then import the zip it writes."
            : "Signs in as you, with your own delegated access. Read-only: nothing is written to Azure, and VPN shared keys are never read.";
        ShowError(null);
        What_Changed(this, e);
    }

    private void Import_Click(object sender, RoutedEventArgs e) { ImportRequested = true; DialogResult = false; }

    private void ClearSubscriptions()
    {
        _all.Clear();
        _shown.Clear();
        ListHint.Text = "Load the list and choose at least one subscription.";
    }

    private void UpdateCount() =>
        ListHint.Text = $"{_all.Count(s => s.Selected)} of {_all.Count} selected across all search results.";

    private bool ValidateSelection()
    {
        if (ChooseRadio.IsChecked != true || SelectedIds.Count > 0) return true;
        ShowError("Choose at least one subscription or explicitly select every subscription.");
        LoadButton.Focus();
        return false;
    }

    private async void Load_Click(object sender, RoutedEventArgs e)
    {
        ShowError(null);
        using var loading = _loading = new CancellationTokenSource();
        ClearSubscriptions();
        LoadButton.IsEnabled = StartButton.IsEnabled = ScriptButton.IsEnabled = false;
        AuthCombo.IsEnabled = TenantBox.IsEnabled = false;
        ListHint.Text = "Signing in and listing subscriptions…";
        try
        {
            var auth = BuildAuth((info, _) => Dispatcher.InvokeAsync(() =>
            {
                if (!loading.IsCancellationRequested) ShowDeviceCode(info);
            }).Task);
            var subs = await _vm.ListSubscriptionsAsync(auth, loading.Token);
            if (loading.IsCancellationRequested) return;
            _all.AddRange(subs.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).Select(s => new SubscriptionPick(s)));
            foreach (var pick in _all) pick.PropertyChanged += (_, _) => UpdateCount();
            ApplyFilter();
            if (_all.Count == 0) ListHint.Text = "No subscriptions are visible. Check your access and load the list again.";
            else UpdateCount();
            SearchBox.Focus();
        }
        catch (OperationCanceledException) when (loading.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (loading.IsCancellationRequested) return;
            ClearSubscriptions();
            ShowError($"Could not list subscriptions: {DelegatedCredential.CleanMessage(ex.Message)}");
        }
        finally
        {
            _loading = null;
            if (IsLoaded)
            {
                LoadButton.IsEnabled = ScriptButton.IsEnabled = AuthCombo.IsEnabled = TenantBox.IsEnabled = true;
                DeviceCodePanel.Visibility = Visibility.Collapsed;
                What_Changed(this, e);
            }
        }
    }

    private void Search_Changed(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void ApplyFilter()
    {
        var q = SearchBox.Text.Trim();
        _shown.Clear();
        foreach (var s in _all)
            if (q.Length == 0 || s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || s.Id.Contains(q, StringComparison.OrdinalIgnoreCase) || s.TenantId.Contains(q, StringComparison.OrdinalIgnoreCase))
                _shown.Add(s);
    }

    private void ShowDeviceCode(DeviceCodeInfo info)
    {
        DeviceCodePanel.Visibility = Visibility.Visible;
        DeviceCodeText.Text = $"Open {info.VerificationUri} on any device and enter this code.";
        DeviceCodeBox.Text = info.UserCode;
    }

    private void CopyCode_Click(object sender, RoutedEventArgs e)
    {
        try { Clipboard.SetText(DeviceCodeBox.Text); } catch { /* clipboard busy */ }
    }

    private void ShowError(string? message)
    {
        ErrorText.Text = message ?? "";
        ErrorText.Visibility = message is null ? Visibility.Collapsed : Visibility.Visible;
        if (message is not null)
            System.Windows.Automation.Peers.UIElementAutomationPeer.FromElement(ErrorText)
                ?.RaiseAutomationEvent(System.Windows.Automation.Peers.AutomationEvents.LiveRegionChanged);
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;

    // Offline mode, step 1: save a read-only az CLI script for the scope and options chosen above.
    private async void SaveScript_Click(object sender, RoutedEventArgs e)
    {
        ShowError(null);
        ScriptSaved.Visibility = Visibility.Collapsed;
        bool single = SingleRadio.IsChecked == true;
        if (!ValidateSelection()) return;
        var sub = SubscriptionBox.Text.Trim();
        string script;
        try
        {
            script = MainViewModel.CollectionScriptText(new AzScope.Core.Offline.CollectionScriptOptions
            {
                Subscription = single ? sub : null,
                Subscriptions = SelectedIds,
                EffectiveState = EffectiveCheck.IsChecked == true,
                FollowReferences = FollowCheck.IsChecked == true,
            });
        }
        catch (ArgumentException ex)
        {
            ShowError(ex.Message);
            if (single) SubscriptionBox.Focus();
            return;
        }

        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Filter = "PowerShell script (*.ps1)|*.ps1",
            FileName = single && sub.Length > 0 ? $"collect-network-{sub[..8]}.ps1" : "collect-network.ps1",
            Title = "Save collection script",
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            await System.IO.File.WriteAllTextAsync(dlg.FileName, script, new System.Text.UTF8Encoding(true));
        }
        catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException)
        {
            ShowError($"Could not save the script: {ex.Message}");
            return;
        }
        if (single) { _settings.LastSubscriptionId = sub; _settings.Save(); }
        ScriptSaved.Text = $"Saved {System.IO.Path.GetFileName(dlg.FileName)}. Run it with pwsh, then import the zip it writes from Open, Import offline collection.";
        ScriptSaved.Visibility = Visibility.Visible;
        System.Windows.Automation.Peers.UIElementAutomationPeer.FromElement(ScriptSaved)
            ?.RaiseAutomationEvent(System.Windows.Automation.Peers.AutomationEvents.LiveRegionChanged);
    }

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        Heading.Text = "New scan · 1 of 2";
        Review.Visibility = BackButton.Visibility = Visibility.Collapsed;
        ModeSwitch.IsEnabled = true;
        Setup.Visibility = Visibility.Visible;
        StartButton.Content = "Review scope";
        StartButton.Focus();
    }

    private void Start_Click(object sender, RoutedEventArgs e)
    {
        ShowError(null);
        bool single = SingleRadio.IsChecked == true;
        var sub = SubscriptionBox.Text.Trim();
        if (NeedsSubscriptions && single && !Guid.IsMatch(sub))
        {
            ShowError("Enter the subscription ID as a GUID. Run az account show --query id to find it.");
            SubscriptionBox.Focus();
            return;
        }

        if (NeedsSubscriptions && !ValidateSelection()) return;
        if (Setup.Visibility == Visibility.Visible)
        {
            var reads = new[] { Network ? "Network" : null, AccessCheck.IsChecked == true ? "Resource access" : null,
                EntraCheck.IsChecked == true ? "Entra" : null };
            var scope = !NeedsSubscriptions ? "Tenant only" : single ? sub :
                AllRadio.IsChecked == true ? "Every subscription visible to this sign-in" :
                string.Join(Environment.NewLine, _all.Where(s => s.Selected).Select(s => $"{s.Name} · {s.Id}"));
            Summary.Text = string.Join(", ", reads.Where(item => item is not null))
                + $"\nSign-in: {Label(Mode)}\nTenant: {Tenant ?? "Home tenant"}\n\n{scope}"
                + (Network ? $"\n\nEffective routes: {(EffectiveCheck.IsChecked == true ? "Yes" : "No")}"
                    + $"\nFollow references outside scope: {(FollowCheck.IsChecked == true ? "Yes" : "No")}" : "");
            Heading.Text = "Review scan · 2 of 2";
            Setup.Visibility = Visibility.Collapsed;
            ModeSwitch.IsEnabled = false;
            BackButton.Visibility = Review.Visibility = Visibility.Visible;
            Review.ScrollToTop();
            StartButton.Content = "Start scan";
            BackButton.Focus();
            return;
        }

        var options = new ScanOptions
        {
            SingleSubscription = single ? sub : null,
            SubscriptionIds = SelectedIds,
            TenantId = Tenant,
            IncludeEffectiveState = EffectiveCheck.IsChecked == true,
            FollowReferences = FollowCheck.IsChecked == true,
            AuthDescription = DelegatedCredential.Describe(Mode),
        };
        // The scan runs after this dialog closes, so a device code goes to the main window's status bar.
        var auth = BuildAuth((info, _) => Dispatcher.InvokeAsync(() =>
        {
            _vm.StatusText = $"Sign in: open {info.VerificationUri} and enter {info.UserCode} (copied to the clipboard).";
            try { Clipboard.SetText(info.UserCode); } catch { /* clipboard busy */ }
        }).Task);
        Auth = auth;
        Request = Network ? new ScanRequest { Auth = auth, Options = options } : null;
        ReadAccess = AccessCheck.IsChecked == true;
        ReadEntra = EntraCheck.IsChecked == true;
        SingleSubscription = single && NeedsSubscriptions ? sub : null;
        SubscriptionIds = options.SubscriptionIds;

        _settings.AuthMode = Mode;
        _settings.TenantId = Tenant;
        if (single && NeedsSubscriptions) _settings.LastSubscriptionId = sub;
        _settings.IncludeEffectiveState = options.IncludeEffectiveState;
        _settings.FollowReferences = options.FollowReferences;
        _settings.Save();
        DialogResult = true;
    }
}
