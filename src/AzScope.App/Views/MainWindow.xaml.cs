using System.IO;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Input;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using AzScope.App.Services;
using AzScope.App.ViewModels;
using AzScope.Core.Export;
using AzScope.Core.Layout;
using Microsoft.Win32;

namespace AzScope.App.Views;

public partial class MainWindow : Window
{
    public MainViewModel ViewModel { get; } = new();
    public ReachabilityViewModel Reach { get; private set; } = null!;
    public ExposureViewModel Exposure { get; private set; } = null!;
    public GuardrailsViewModel Guard { get; private set; } = null!;
    public IpPlanViewModel IpPlan { get; private set; } = null!;
    public OrphansViewModel Orphans { get; private set; } = null!;
    public AccessViewModel Access { get; private set; } = null!;
    public UpdateViewModel Updates { get; } = new();
    private CancellationTokenSource? _scanCts;

    public MainWindow()
    {
        InitializeComponent();
        DataContext = ViewModel;
        Reach = new ReachabilityViewModel(ViewModel);
        ReachTab.DataContext = Reach;
        Exposure = new ExposureViewModel(ViewModel);
        ExposureTab.DataContext = Exposure;
        Guard = new GuardrailsViewModel(ViewModel);
        GuardTab.DataContext = Guard;
        IpPlan = new IpPlanViewModel(ViewModel);
        IpTab.DataContext = IpPlan;
        Orphans = new OrphansViewModel(ViewModel);
        OrphansTab.DataContext = Orphans;
        Access = new AccessViewModel(ViewModel);
        IdentityPane.DataContext = Access;
        // The tab strip scrolls sideways on narrow windows: keep the selected tab in view, also when code switches tabs.
        Tabs.SelectionChanged += (_, e) => { if (ReferenceEquals(e.OriginalSource, Tabs) && Tabs.SelectedItem is TabItem t) t.BringIntoView(); };
        // A line's id can change when the diagram is rebuilt, so a highlighted line is let go; a highlighted item stays.
        ViewModel.DiagramChanged += () => { if (_focusIsLine) _focusId = null; Redraw(); };
        AttachDiagramPan();
        // Smaller screens: fit a new snapshot on first view, and close the details pane and fold the legend when space is short.
        ViewModel.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(MainViewModel.Snapshot)) _fitPending = true; };
        ViewModel.DiagramChanged += () => Dispatcher.BeginInvoke(FitPendingDiagram, System.Windows.Threading.DispatcherPriority.Loaded);
        DiagramScroll.SizeChanged += (_, e) => { if (e.HeightChanged) FitLegendToHeight(); FitPendingDiagram(); };
        DiagramScroll.IsVisibleChanged += (_, _) => Dispatcher.BeginInvoke(FitPendingDiagram, System.Windows.Threading.DispatcherPriority.Loaded);
        if (DiagramTab.Content is FrameworkElement topologyPage) topologyPage.SizeChanged += (_, e) => { if (e.WidthChanged) FitInspectorToWidth(); };
        ViewModel.DiagramChanged += Reach.Reset;
        ViewModel.DiagramChanged += () => Exposure.Refresh();
        ViewModel.DiagramChanged += () => Guard.Refresh();
        ViewModel.DiagramChanged += () => IpPlan.Refresh();
        ViewModel.DiagramChanged += () => Orphans.Refresh();
        ViewModel.DiagramChanged += () => Access.Refresh();
        ViewModel.IdentityChanged += () => { Access.Refresh(force: true); Exposure.Refresh(force: true); };
        ViewModel.SectionChanged += (_, section) => { if (section != AppSection.Network) Access.EntraPage = section == AppSection.Entra; };
        ViewModel.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.SelectedSubnet)) { Redraw(); Exposure.ShowFor(ViewModel.SelectedSubnet?.Id); }
            if (e.PropertyName is nameof(MainViewModel.SelectedSubnet) or nameof(MainViewModel.IsBusy) or nameof(MainViewModel.Snapshot))
                RefreshSubnetButton.IsEnabled = !ViewModel.IsBusy && ViewModel.SelectedSubnet is not null && ViewModel.Snapshot is { Meta.IsSample: false };
            // Narrator only reads a live region when told it changed.
            if (e.PropertyName == nameof(MainViewModel.StatusText))
                UIElementAutomationPeer.FromElement(StatusLine)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        };
        // The navigation rail picks the view; keep its tick in step when code or a keyboard shortcut changes the view.
        // The app opens on Exposure: what the internet can reach is the first question.
        Tabs.SelectedItem = ExposureTab;
        Tabs.SelectionChanged += (_, e) => { if (ReferenceEquals(e.OriginalSource, Tabs)) SyncNav(); };
        ViewModel.SectionChanged += (_, _) => SyncNav();
        Access.PropertyChanged += (_, e) => { if (e.PropertyName is nameof(AccessViewModel.ResourceViewIndex) or nameof(AccessViewModel.EntraViewIndex)) SyncNav(); };
        Loaded += (_, _) => SyncNav();
        RailScroll.SizeChanged += (_, e) => { if (e.HeightChanged) FitRail(); };
        ThemeManager.Changed += UpdateThemeButton;
        SourceInitialized += (_, _) => ThemeManager.ApplyTitleBar(this);
        UpdateThemeButton();
        // Update checks: the banner shares the scan progress row, so it waits while a scan is running.
        Updates.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(UpdateViewModel.ShowBanner)) SyncUpdateBanner(); };
        ViewModel.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(MainViewModel.ShowScanProgress)) SyncUpdateBanner(); };
        SyncUpdateChannel();
        // A few seconds after start-up, so the first window paints and any snapshot opens first. Never blocks: all off the UI thread.
        ContentRendered += async (_, _) =>
        {
            await Updates.LoadAsync();
            SyncUpdateChannel();
            await Task.Delay(TimeSpan.FromSeconds(3));
            await Updates.CheckOnStartupAsync();
        };
    }

    // ----- update checks -----

    private void SyncUpdateBanner() =>
        UpdateBanner.Visibility = Updates.ShowBanner && !ViewModel.ShowScanProgress ? Visibility.Visible : Visibility.Collapsed;

    private void SyncUpdateChannel()
    {
        ChannelStableItem.IsChecked = Updates.Channel == AzScope.Core.Updates.UpdateChannel.Stable;
        ChannelBetaItem.IsChecked = Updates.Channel == AzScope.Core.Updates.UpdateChannel.Beta;
        ChannelPreviewItem.IsChecked = Updates.Channel == AzScope.Core.Updates.UpdateChannel.Preview;
        UpdateChannelMenu.Header = $"Update channel: {UpdateViewModel.ChannelName(Updates.Channel)}";
        CheckUpdatesItem.ToolTip = $"You have AzScope {Updates.Current.Display}. Looks for a newer {UpdateViewModel.ChannelName(Updates.Channel)} version on GitHub.";
    }

    private void UpdateChannel_Click(object sender, RoutedEventArgs e)
    {
        if (sender is MenuItem { Tag: string tag } && Enum.TryParse<AzScope.Core.Updates.UpdateChannel>(tag, out var channel)) Updates.Channel = channel;
        SyncUpdateChannel();
    }

    private async void CheckUpdates_Click(object sender, RoutedEventArgs e)
    {
        ViewModel.StatusText = "Checking GitHub for a newer AzScope…";
        ViewModel.StatusText = await Updates.CheckNowAsync();
    }

    private void UpdateDismiss_Click(object sender, RoutedEventArgs e) => Updates.Dismiss();
    private void UpdateSkip_Click(object sender, RoutedEventArgs e) => Updates.Skip();
    private void UpdateNotes_Click(object sender, RoutedEventArgs e) => Updates.OpenReleasePage();

    private async void UpdateInstall_Click(object sender, RoutedEventArgs e)
    {
        var start = await Updates.DownloadAndInstallAsync(
            update => MessageBox.Show(this,
                $"AzScope {update.Version.Display} is downloaded. Its SHA-256 matches the release and it is signed by AzScope's publisher.\n\n" +
                "Install it now? AzScope closes and Windows' installer opens; it asks for administrator rights.",
                "Install update", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes,
            message => ViewModel.StatusText = message);
        if (start) Application.Current.Shutdown();
    }

    // What the diagram highlights: a clicked item or line (null shows every line the same).
    private string? _focusId;
    private bool _focusIsLine;

    private void SetFocus(string? id, bool line = false)
    {
        _focusId = id; _focusIsLine = line;
        Redraw();
    }

    // A click on an item highlights it and its connections. A subnet, or a VM inside one, also opens that subnet's trace.
    private void DiagramShapeClick(string id)
    {
        // "N more resources" opens in place; "Show fewer" folds it again.
        if (DiagramLayout.IsGroupId(id)) { ViewModel.ToggleGroup(id); SetFocus(id); return; }
        // A folded spoke's card opens it; an open spoke's Fold button folds it.
        if (ViewModel.Diagram?.Find(id) is { } spoke && DiagramLayout.IsSpoke(spoke)) { ViewModel.ToggleSpoke(id); SetFocus(id); return; }
        if (ViewModel.Diagram?.Find(id) is { } shape)
        {
            // Picking an item brings its details up, unless the person closed the pane themselves.
            if (!_inspectorChosen) ShowInspector(true);
            if (shape.Kind == ShapeKind.Subnet && shape.ResourceId is { } sid) ViewModel.SelectSubnetById(sid);
            else if (shape.Kind is ShapeKind.Workload or ShapeKind.ExposedNic && shape.ParentId is { } pid
                     && ViewModel.Diagram.Find(pid) is { Kind: ShapeKind.Subnet, ResourceId: { } psid }) ViewModel.SelectSubnetById(psid);
        }
        SetFocus(id);
    }

    /// <summary>"Show on diagram" from a table: select the subnet and highlight its paths.</summary>
    private void ShowSubnetOnDiagram(string subnetId)
    {
        ViewModel.SelectSubnetById(subnetId);
        SetFocus(DiagramLayout.Key(subnetId));
    }

    // ----- Topology on smaller screens -----
    // Below these sizes the details pane starts closed and the legend starts folded, so the diagram keeps the room.
    // Once the person opens or closes either one, their choice stands for the session.
    private const double InspectorAutoWidth = 1300, LegendAutoHeight = 760;
    private bool _inspectorChosen, _legendChosen, _fitPending;

    private void ToggleInspector_Click(object sender, RoutedEventArgs e)
    {
        _inspectorChosen = true;
        ShowInspector(Inspector.Visibility != Visibility.Visible);
    }

    private void ShowInspector(bool show)
    {
        Inspector.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        InspectorToggle.IsChecked = show;
    }

        // The pane follows the page's own width only: the canvas narrows when the pane opens, so reacting to the
    // canvas would close a pane that picking an item has just opened.
    private void FitInspectorToWidth()
    {
        if (DiagramTab.Content is FrameworkElement page && page.ActualWidth > 0 && !_inspectorChosen)
            ShowInspector(page.ActualWidth >= InspectorAutoWidth);
    }

    private void FitLegendToHeight()
    {
        if (DiagramScroll.ActualHeight > 0 && !_legendChosen)
            LegendFold.IsChecked = DiagramScroll.ActualHeight >= LegendAutoHeight;
    }

    // A newly opened snapshot is fitted to the window once the Topology page has a size, so the whole estate is in view.
    private void FitPendingDiagram()
    {
        if (!_fitPending || ViewModel.Diagram is null || !DiagramScroll.IsVisible || DiagramScroll.ActualWidth <= 0) return;
        _fitPending = false;
        // Like Fit, but never above 100%: a small estate opens at its normal size rather than blown up.
        var fit = Math.Min((DiagramScroll.ActualWidth - 24) / ViewModel.Diagram.Width, (DiagramScroll.ActualHeight - 24) / ViewModel.Diagram.Height);
        ViewModel.Zoom = Math.Clamp(Math.Floor(fit * 20) / 20, 0.3, 1.0);
    }

    private void DiagramViewMenu_Click(object sender, RoutedEventArgs e)
    {
        DiagramViewMenu.PlacementTarget = DiagramViewMenuButton;
        DiagramViewMenu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
        LegendMenuItem.IsChecked = DiagramLegend.Visibility == Visibility.Visible;
        DiagramViewMenu.IsOpen = true;
    }

    private void LegendMenu_Click(object sender, RoutedEventArgs e)
    {
        DiagramLegend.Visibility = LegendMenuItem.IsChecked ? Visibility.Visible : Visibility.Collapsed;
        if (LegendMenuItem.IsChecked) { _legendChosen = true; LegendFold.IsChecked = true; }
    }

    private void LegendFold_Click(object sender, RoutedEventArgs e) => _legendChosen = true;

    private void OpenReach_Click(object sender, RoutedEventArgs e)
    {
        Reach.Source = ViewModel.SelectedSubnet;
        Tabs.SelectedItem = ReachTab;
    }

    private void ReviewResource_Click(object sender, RoutedEventArgs e)
    {
        ViewModel.FindingSearch = ViewModel.Diagram?.Find(_focusId!)?.ResourceId ?? ShapeLabel.Text;
        ViewModel.FindingSeverity = "All severities";
        ViewModel.FindingsOnlyInbound = ViewModel.FindingsOnlyBypass = false;
        Tabs.SelectedItem = FindingsTab;
    }

    private void CloseFinding_Click(object sender, RoutedEventArgs e) => FindingsGrid.UnselectAll();

    private void FindingCopyId_Click(object sender, RoutedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is not FindingRow { ResourceId: { Length: > 0 } id }) return;
        try { Clipboard.SetText(id); ViewModel.StatusText = "Resource ID copied."; }
        catch (System.Runtime.InteropServices.ExternalException) { ViewModel.StatusText = "The clipboard is busy. Try again."; }
    }

    private void FindingTopology_Click(object sender, RoutedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is not FindingRow row || ViewModel.Diagram is not { } diagram) return;
        var id = DiagramLayout.Key(row.ResourceId);
        if (diagram.Find(id) is not null) DiagramShapeClick(id);
        else if (ViewModel.SubnetIdOf(row.ResourceId) is { } subnet) ShowSubnetOnDiagram(subnet);
        else { ViewModel.StatusText = "This resource is outside the visible topology."; return; }
        ShowInspector(true);
        Tabs.SelectedItem = DiagramTab;
    }

    private void Redraw()
    {
        var shape = !_focusIsLine && _focusId is not null ? ViewModel.Diagram?.Find(_focusId) : null;
        ShapeDetails.Visibility = shape is null ? Visibility.Collapsed : Visibility.Visible;
        if (shape is not null)
        {
            ShapeLabel.Text = shape.Label;
            ShapeInfo.Text = string.Join(Environment.NewLine, shape.Lines.Prepend(shape.Kind.ToString())
                .Concat(shape.Data.Select(pair => $"{pair.Key} · {pair.Value}")).Distinct());
        }
        if (ViewModel.Diagram is null) { DiagramCanvas.Children.Clear(); return; }
        var selected = ViewModel.SelectedSubnet is { } s ? DiagramLayout.Key(s.Id) : null;
        // Redrawing replaces every node, so keep keyboard focus on the subnet that had it.
        var focusedKey = (Keyboard.FocusedElement as DiagramNode)?.Key;
        var focus = _focusId is null ? null
            : _focusIsLine ? DiagramFocus.ForConnector(ViewModel.Diagram, _focusId) : DiagramFocus.ForShape(ViewModel.Diagram, _focusId);
        DiagramRenderer.Render(DiagramCanvas, ViewModel.Diagram, ViewModel.HiddenLayers(), selected, focus, new DiagramEvents
        {
            ShapeClick = DiagramShapeClick,
            ConnectorClick = id => SetFocus(id, line: true),
            Clear = () => SetFocus(null),
            // Store the move and redraw with the lines routed round the new position; layout runs off the UI thread.
            ShapeMoved = (id, dx, dy) => ViewModel.MoveShape(id, dx, dy),
        });
        if (focusedKey is not null && SubnetNodes().FirstOrDefault(n => n.Key == focusedKey) is { } again)
            Dispatcher.BeginInvoke(() => again.Focus(), System.Windows.Threading.DispatcherPriority.Input);
    }

    /// <summary>
    /// Dragging empty space on the diagram (the canvas, or the inside of a subscription or VNet box) pans the view, like
    /// the HTML report; a click there clears the highlight. Items and box titles handle their own presses (they move), and
    /// a line's click still reaches the line because the mouse is only captured once the drag has begun.
    /// </summary>
    private void AttachDiagramPan()
    {
        Point? start = null;
        double h0 = 0, v0 = 0;
        bool panning = false;
        DiagramCanvas.MouseLeftButtonDown += (_, e) =>
        {
            start = e.GetPosition(DiagramScroll);
            h0 = DiagramScroll.HorizontalOffset; v0 = DiagramScroll.VerticalOffset;
            panning = false;
        };
        DiagramCanvas.MouseMove += (_, e) =>
        {
            if (start is not { } s0 || e.LeftButton != MouseButtonState.Pressed) { start = null; return; }
            var p = e.GetPosition(DiagramScroll);
            double dx = p.X - s0.X, dy = p.Y - s0.Y;
            if (!panning)
            {
                if (Math.Abs(dx) + Math.Abs(dy) < 5) return;
                panning = true;
                DiagramCanvas.CaptureMouse();
                DiagramCanvas.Cursor = Cursors.ScrollAll;
            }
            DiagramScroll.ScrollToHorizontalOffset(h0 - dx);
            DiagramScroll.ScrollToVerticalOffset(v0 - dy);
            e.Handled = true;
        };
        DiagramCanvas.MouseLeftButtonUp += (_, e) =>
        {
            bool wasPanning = panning;
            start = null; panning = false;
            if (wasPanning)
            {
                DiagramCanvas.ReleaseMouseCapture();
                DiagramCanvas.Cursor = null;
                e.Handled = true;
                return;
            }
            if (_focusId is not null) SetFocus(null);
        };
        DiagramCanvas.LostMouseCapture += (_, _) => { if (panning) { panning = false; start = null; DiagramCanvas.Cursor = null; } };
    }

    private IEnumerable<DiagramNode> SubnetNodes() => DiagramCanvas.Children.OfType<DiagramNode>().Where(n => n.IsSubnet);

    // Arrow keys move between subnets: to the nearest one whose centre lies in that direction.
    private void DiagramCanvas_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (Keyboard.FocusedElement is not DiagramNode { IsSubnet: true } from) return;
        var (dx, dy) = e.Key switch { Key.Left => (-1, 0), Key.Right => (1, 0), Key.Up => (0, -1), Key.Down => (0, 1), _ => (0, 0) };
        if (dx == 0 && dy == 0) return;
        var a = Centre(from);
        var next = SubnetNodes().Where(n => n != from)
            .Select(n => (n, d: Centre(n) - a))
            .Where(t => t.d.X * dx + t.d.Y * dy > 1)
            // Favour shapes straight ahead: distance along the arrow plus twice the sideways offset.
            .OrderBy(t => Math.Abs(t.d.X * dx + t.d.Y * dy) + 2 * Math.Abs(t.d.X * dy + t.d.Y * dx))
            .Select(t => t.n).FirstOrDefault();
        next?.Focus();
        e.Handled = true;
    }

    private static Point Centre(DiagramNode n) => new(Canvas.GetLeft(n) + n.Width / 2, Canvas.GetTop(n) + n.Height / 2);

    // Ctrl + / Ctrl - zoom the diagram, Ctrl 0 fits it.
    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        base.OnPreviewKeyDown(e);
        // Ctrl+K: go to a view, a subnet, or the subnet holding an IP address.
        if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.K)
        {
            e.Handled = true;
            OpenGoTo();
            return;
        }
        // Ctrl+1, Ctrl+2 and Ctrl+3 switch between the Network, Resource access and Entra pages.
        if (Keyboard.Modifiers == ModifierKeys.Control && e.Key is Key.D1 or Key.NumPad1 or Key.D2 or Key.NumPad2 or Key.D3 or Key.NumPad3)
        {
            ViewModel.Section = e.Key switch { Key.D2 or Key.NumPad2 => AppSection.Resource, Key.D3 or Key.NumPad3 => AppSection.Entra, _ => AppSection.Network };
            e.Handled = true;
            return;
        }
        if (ViewModel.IdentitySection) return;   // the diagram's keys belong to the Network page
        // Esc clears a highlight on the diagram.
        if (e.Key == Key.Escape && Tabs.SelectedIndex == 0 && _focusId is not null && Keyboard.Modifiers == ModifierKeys.None) { SetFocus(null); e.Handled = true; return; }
        if (Keyboard.Modifiers != ModifierKeys.Control || !ViewModel.HasSnapshot || Tabs.SelectedIndex != 0) return;
        switch (e.Key)
        {
            case Key.OemPlus or Key.Add: ZoomIn_Click(this, e); e.Handled = true; break;
            case Key.OemMinus or Key.Subtract: ZoomOut_Click(this, e); e.Handled = true; break;
            case Key.D0 or Key.NumPad0: Fit_Click(this, e); e.Handled = true; break;
        }
    }

    // Theme menu: Match Windows (default), Light or Dark. The tick shows the saved choice, and the
    // button's tooltip says what is showing now.
    private void UpdateThemeButton()
    {
        ThemeSystemItem.IsChecked = ThemeManager.Choice == ThemeChoice.System;
        ThemeLightItem.IsChecked = ThemeManager.Choice == ThemeChoice.Light;
        ThemeDarkItem.IsChecked = ThemeManager.Choice == ThemeChoice.Dark;
        var showing = ThemeManager.IsDark ? "dark" : "light";
        ThemeButton.ToolTip = ThemeManager.Choice == ThemeChoice.System
            ? $"Settings. Theme: matching Windows (currently {showing})"
            : $"Settings. Theme: {showing}";
    }

    private void Theme_Click(object sender, RoutedEventArgs e) => ShowMenu((Button)sender);

    private void ThemeItem_Click(object sender, RoutedEventArgs e)
    {
        if (sender is MenuItem { Tag: string tag } && Enum.TryParse<ThemeChoice>(tag, out var choice)) ThemeManager.Set(choice);
        UpdateThemeButton();
    }

    // ----- navigation rail -----

    // A rail row's Uid names its view: n:<network TabItem name>, r:<Resource access tab index>, e:<Entra tab index>,
    // or s:<page> for a page's own row, which opens that page on the view it last showed.
    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not UIElement { Uid: { Length: > 2 } uid }) return;
        var arg = uid[2..];
        switch (uid[0])
        {
            case 'n':
                ViewModel.Section = AppSection.Network;
                if (FindName(arg) is TabItem tab) Tabs.SelectedItem = tab;
                break;
            case 'r' when int.TryParse(arg, out var r):
                ViewModel.Section = AppSection.Resource;
                Access.ResourceViewIndex = r;
                break;
            case 'e' when int.TryParse(arg, out var en):
                ViewModel.Section = AppSection.Entra;
                Access.EntraViewIndex = en;
                break;
            case 's' when Enum.TryParse<AppSection>(arg, out var section):
                ViewModel.Section = section;
                break;
        }
        SyncNav();
    }

    private IEnumerable<RadioButton> NavRows(DependencyObject parent)
    {
        foreach (var child in LogicalTreeHelper.GetChildren(parent).OfType<DependencyObject>())
        {
            if (child is RadioButton rb) yield return rb;
            foreach (var nested in NavRows(child)) yield return nested;
        }
    }

    /// <summary>Ticks the rail row of the view on screen, and only that row.</summary>
    private void SyncNav()
    {
        var current = ViewModel.Section switch
        {
            AppSection.Resource => $"r:{Access.ResourceViewIndex}",
            AppSection.Entra => $"e:{Access.EntraViewIndex}",
            _ => $"n:{(Tabs.SelectedItem as TabItem)?.Name}",
        };
        foreach (var row in NavRows(NavList))
        {
            row.ToolTip ??= (row.Content as string)?.Replace("_", "");
            row.IsChecked = row.Uid == current;
            if (row.IsChecked == true)
            {
                WorkspaceTitle.Text = (row.Content as string)?.Replace("_", "");
                // Unfold the module that holds the view on screen, so the tick is never hidden.
                var fold = row.Uid[0] switch { 'r' => ResFold, 'e' => EntraFold, _ => row.Uid == "n:ScopeTab" ? null : NetFold };
                if (fold is not null) fold.IsChecked = true;
                _activeFold = fold;
                Dispatcher.BeginInvoke(FitRail, System.Windows.Threading.DispatcherPriority.Loaded);
                row.BringIntoView();
            }
        }
    }

    private System.Windows.Controls.Primitives.ToggleButton? _activeFold;

    // On a short window the rail folds the modules the person is not using, so the views of the one in use
    // fit without a scrollbar. Each module's heading stays, so one click opens it again.
    private void FitRail()
    {
        if (RailScroll.Tag is not null || _activeFold is null || RailScroll.ViewportHeight <= 0) return;
        if (RailScroll.ExtentHeight <= RailScroll.ViewportHeight + 1) return;
        foreach (var fold in new[] { NetFold, ResFold, EntraFold })
            if (!ReferenceEquals(fold, _activeFold)) fold.IsChecked = false;
    }

    private static IEnumerable<TextBlock> NavHeadings(DependencyObject parent)
    {
        foreach (var child in LogicalTreeHelper.GetChildren(parent).OfType<DependencyObject>())
        {
            if (child is TextBlock { Style: { } st } t && ReferenceEquals(st, Application.Current.TryFindResource("NavGroup"))) yield return t;
            foreach (var nested in NavHeadings(child)) yield return nested;
        }
    }

    private void ToggleRail_Click(object sender, RoutedEventArgs e)
    {
        bool compact = RailScroll.Tag is null;
        RailScroll.Tag = compact ? "Compact" : null;
        NavRail.Width = compact ? 70 : 224;
        // Compact shows icons only: module and group headings go, and every module opens so each view keeps its icon.
        foreach (var fold in new[] { NetFold, ResFold, EntraFold })
        {
            if (compact) fold.IsChecked = true;
            fold.Visibility = compact ? Visibility.Collapsed : Visibility.Visible;
        }
        foreach (var heading in NavHeadings(NavList))
            heading.Visibility = compact ? Visibility.Collapsed : Visibility.Visible;
        SyncNav();
    }

    // ----- go to (Ctrl+K) -----

    private void GoTo_Click(object sender, RoutedEventArgs e) => OpenGoTo();

    private void OpenGoTo()
    {
        var items = new List<GoToItem>();
        foreach (var row in NavRows(NavList))
        {
            if (row.Visibility != Visibility.Visible || row.Content is not string text) continue;
            var page = row.Uid[0] switch { 'r' => "Resource access", 'e' => "Entra", _ => "Network" };
            items.Add(new GoToItem(text.Replace("_", ""), page, "View", row.Uid, false));
        }
        foreach (var s in ViewModel.Subnets)
            items.Add(new GoToItem(s.Name, $"{s.Prefix} · {s.Vnet} · {s.Subscription}", "Subnet", s.Id, true, s.Prefix));
        var dlg = new GoToWindow(items) { Owner = this };
        if (dlg.ShowDialog() != true || dlg.Picked is not { } picked) return;
        if (picked.IsSubnet)
        {
            ViewModel.Section = AppSection.Network;
            ShowSubnetOnDiagram(picked.Key);
            Tabs.SelectedItem = DiagramTab;
        }
        else if (NavRows(NavList).FirstOrDefault(r => r.Uid == picked.Key) is { } row)
        {
            Nav_Click(row, new RoutedEventArgs());
            row.Focus();
        }
    }

    // ----- open -----

    private void Open_Click(object sender, RoutedEventArgs e) => ShowMenu((Button)sender);

    private static void ShowMenu(Button b)
    {
        b.ContextMenu.PlacementTarget = b;
        b.ContextMenu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
        b.ContextMenu.IsOpen = true;
    }

    private async void OpenFile_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "Snapshot (*.json)|*.json|All files|*.*", Title = "Open snapshot" };
        if (dlg.ShowDialog(this) == true) await ViewModel.OpenSnapshotAsync(dlg.FileName);
    }

    private void OpenSample_Click(object sender, RoutedEventArgs e) => ViewModel.OpenSample();

    // Offline mode, step 2: load the zip (or folder, or manifest.json) the collection script wrote. Never connects.
    private async void ImportCollection_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Filter = "Offline collection (*.zip;manifest.json)|*.zip;manifest.json|All files|*.*",
            Title = "Import offline collection",
        };
        if (dlg.ShowDialog(this) != true) return;
        _scanCts = new CancellationTokenSource();
        await ViewModel.ImportCollectionAsync(dlg.FileName, _scanCts.Token);
    }

    private async void Compare_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Snapshot is null) return;
        var dlg = new OpenFileDialog { Filter = "Snapshot (*.json)|*.json|All files|*.*", Title = "Compare with an earlier snapshot" };
        if (dlg.ShowDialog(this) != true) return;
        await ViewModel.CompareWithAsync(dlg.FileName);
        if (ViewModel.HasComparison) Tabs.SelectedItem = ChangesTab;
    }

    private async void ChangesCsv_Click(object sender, RoutedEventArgs e)
    {
        if (await Task.Run(ViewModel.ChangesCsv) is not { } csv) return;
        if (Save("CSV (*.csv)|*.csv", "changes.csv") is { } f)
        {
            await File.WriteAllTextAsync(f, csv, new System.Text.UTF8Encoding(true));
            Done(f);
        }
    }

    // ----- scan -----

    // The empty state's "Scan a subscription" button: the scan dialog with Network ticked.
    private void Scan_Click(object sender, RoutedEventArgs e) => RunScanDialog(AppSection.Network);

    // The top bar's Scan button: one dialog for Network, Resource access and Entra, with the page on screen ticked.
    private void ScanOpen_Click(object sender, RoutedEventArgs e) => RunScanDialog(ViewModel.Section);

    private async void RunScanDialog(AppSection page)
    {
        var dlg = new ScanWindow(ViewModel, page) { Owner = this };
        if (dlg.ShowDialog() != true)
        {
            if (dlg.ImportRequested) ImportCollection_Click(this, new RoutedEventArgs());
            else if (dlg.Alternative == "mg") AccessScan_Click(this, new RoutedEventArgs());
            else if (dlg.Alternative == "tenants") EntraScan_Click(this, new RoutedEventArgs());
            return;
        }
        _scanCts?.Dispose();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;
        if (dlg.Auth is { } auth) ViewModel.UseSignIn(auth);   // one sign-in for every read below
        // Each ticked read runs in turn; Cancel stops the one running and skips the rest.
        if (dlg.Request is { } request)
        {
            await ViewModel.ScanAsync(request, ct);
            Fit_Click(this, new RoutedEventArgs());
        }
        if (dlg.ReadAccess && !ct.IsCancellationRequested)
            await ViewModel.ScanResourceAccessAsync(ct, dlg.SingleSubscription, dlg.SubscriptionIds.Count > 0 ? dlg.SubscriptionIds : null);
        if (dlg.ReadEntra && !ct.IsCancellationRequested)
            await ViewModel.ScanEntraAsync(ct);
        // Show what was read: the first ticked page, unless the person is already on one of them.
        var read = new List<AppSection>();
        if (dlg.Request is not null) read.Add(AppSection.Network);
        if (dlg.ReadAccess) read.Add(AppSection.Resource);
        if (dlg.ReadEntra) read.Add(AppSection.Entra);
        if (read.Count > 0 && !read.Contains(ViewModel.Section)) ViewModel.Section = read[0];
    }

    // Stops a running scan or import. A stopped live scan can be started again and carries on from its checkpoint.
    private void CancelScan_Click(object sender, RoutedEventArgs e) => _scanCts?.Cancel();

    // ----- export -----

    private void Export_Click(object sender, RoutedEventArgs e) => ShowMenu((Button)sender);

    private async void ExportItem_Click(object sender, RoutedEventArgs e)
    {
        // The Export menu's items, or the identity pages' "Report (HTML)" button.
        var kind = (string)((FrameworkElement)sender).Tag;
        if (kind == "access") { await SaveIdentityReportAsync("azure-identity", a => AzScope.Core.Access.AccessHtml.Render(a)); return; }
        var snap = ViewModel.Snapshot;
        if (snap is null) return;
        var stem = $"azure-network-{snap.Meta.TakenAt:yyyyMMdd-HHmm}";
        try
        {
            switch (kind)
            {
                case "vsdx":
                    if (Save("Visio drawing (*.vsdx)|*.vsdx", stem + ".vsdx") is { } v) { await Task.Run(() => VsdxExporter.Write(snap, v)); Done(v); }
                    break;
                case "review":
                    var redact = RedactItem.IsChecked;
                    if (Save("Review pack (*.zip)|*.zip", stem + (redact ? "-review-redacted.zip" : "-review.zip")) is { } z
                        && await ViewModel.ExportReviewPackAsync(z, redact) is { } written) Done(written);
                    break;
                case "drawio":
                    if (Save("draw.io diagram (*.drawio)|*.drawio", stem + ".drawio") is { } d) { await File.WriteAllTextAsync(d, await Task.Run(() => DrawioExporter.Render(snap))); Done(d); }
                    break;
                case "html":
                    if (Save("Interactive HTML (*.html)|*.html", stem + ".html") is { } h) { await File.WriteAllTextAsync(h, await Task.Run(() => HtmlReport.Render(snap))); Done(h); }
                    break;
                case "image":
                    if (Save("PNG image (*.png)|*.png|SVG image (*.svg)|*.svg", stem + ".png") is { } img)
                    {
                        if (img.EndsWith(".svg", StringComparison.OrdinalIgnoreCase))
                        {
                            var (diagram, hidden) = (ViewModel.Diagram!, ViewModel.HiddenLayers());
                            await File.WriteAllTextAsync(img, await Task.Run(() => SvgExporter.Render(diagram, hidden)));
                        }
                        else await SavePngAsync(img);
                        Done(img);
                    }
                    break;
                case "data":
                    if (Save("Snapshot (*.json)|*.json", stem + ".json") is { } j)
                    {
                        Done(await ViewModel.SaveSnapshotAsync(j));
                    }
                    break;
            }
        }
        catch (Exception ex) { ViewModel.StatusText = $"Export failed: {ex.Message}"; }
    }

    private async void EntraRoleReport_Click(object sender, RoutedEventArgs e) => await SaveIdentityReportAsync("entra-roles", AzScope.Core.Access.EntraRoleReport.Render);

    /// <summary>Saves an HTML report of the open identity snapshot. It needs no network snapshot.</summary>
    private async Task SaveIdentityReportAsync(string name, Func<AzScope.Core.Access.AccessReport, string> render)
    {
        if (ViewModel.Identity?.Access is not { } access) { ViewModel.StatusText = "There is no access data yet. Use Scan resource access or Scan Entra first."; return; }
        var tenant = ViewModel.HasSeveralTenants && ViewModel.ActiveTenant is { } at ? string.Concat(at.Label.Split(' ')[0].Where(char.IsLetterOrDigit)) + "-" : "";
        try
        {
            if (Save("HTML (*.html)|*.html", $"{name}-{tenant}{access.CollectedAt:yyyyMMdd-HHmm}.html") is not { } path) return;
            await File.WriteAllTextAsync(path, await Task.Run(() => render(access)));
            Done(path);
        }
        catch (Exception ex) { ViewModel.StatusText = $"Export failed: {ex.Message}"; }
    }

    private async void FindingsCsv_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Snapshot is null) return;
        if (Save("CSV (*.csv)|*.csv", "findings.csv") is { } f)
        {
            var findingsSnap = ViewModel.Snapshot!;
            await File.WriteAllTextAsync(f, await Task.Run(() => Csv.Findings(findingsSnap)), new System.Text.UTF8Encoding(true));
            Done(f);
        }
    }

    private async void SaveRole_Click(object sender, RoutedEventArgs e)
    {
        if (Save("Role definition (*.json)|*.json", "network-effective-state-reader.json") is { } f)
        {
            await File.WriteAllTextAsync(f, RoleDefinition.Json);
            Done(f + " (set AssignableScopes, then: az role definition create --role-definition <file>)");
        }
    }

    private string? Save(string filter, string name)
    {
        var dlg = new SaveFileDialog { Filter = filter, FileName = name, AddExtension = true };
        return dlg.ShowDialog(this) == true ? dlg.FileName : null;
    }

    private void Done(string path) => ViewModel.StatusText = $"Saved {path}";

    // Drawing the canvas has to happen on the UI thread; the frozen bitmap is then encoded and written on a worker.
    private async Task SavePngAsync(string path)
    {
        // Render the diagram at 2x, on the current theme background.
        var w = (int)Math.Ceiling(DiagramCanvas.Width * 2);
        var h = (int)Math.Ceiling(DiagramCanvas.Height * 2);
        var visual = new DrawingVisual();
        using (var ctx = visual.RenderOpen())
        {
            ctx.DrawRectangle((Brush)FindResource("Bg"), null, new Rect(0, 0, DiagramCanvas.Width, DiagramCanvas.Height));
            ctx.DrawRectangle(new VisualBrush(DiagramCanvas) { Stretch = Stretch.None, AlignmentX = AlignmentX.Left, AlignmentY = AlignmentY.Top },
                null, new Rect(0, 0, DiagramCanvas.Width, DiagramCanvas.Height));
        }
        var bmp = new RenderTargetBitmap(w, h, 192, 192, PixelFormats.Pbgra32);
        bmp.Render(visual);
        bmp.Freeze();
        await Task.Run(() =>
        {
            var enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(bmp));
            using var fs = File.Create(path);
            enc.Save(fs);
        });
    }

    // ----- diagram zoom and navigation -----

    private void ZoomIn_Click(object sender, RoutedEventArgs e) => ViewModel.Zoom = Math.Min(2.0, Math.Round(ViewModel.Zoom + 0.1, 1));
    private void ZoomOut_Click(object sender, RoutedEventArgs e) => ViewModel.Zoom = Math.Max(0.3, Math.Round(ViewModel.Zoom - 0.1, 1));

    private void Fit_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Diagram is null || DiagramScroll.ActualWidth <= 0) return;
        var fit = Math.Min((DiagramScroll.ActualWidth - 24) / ViewModel.Diagram.Width, (DiagramScroll.ActualHeight - 24) / ViewModel.Diagram.Height);
        ViewModel.Zoom = Math.Clamp(Math.Floor(fit * 20) / 20, 0.3, 1.5);
    }

    private void GoRoutes_Click(object sender, RoutedEventArgs e) => Tabs.SelectedIndex = 2;
    private void GoFirewall_Click(object sender, RoutedEventArgs e) => Tabs.SelectedItem = FirewallTab;

    // ----- reachability (snapshot only) -----

    private async void ReachCheck_Click(object sender, RoutedEventArgs e)
    {
        await Reach.CheckAsync();
        if (Reach.HasResult && Reach.Error.Length == 0)
            UIElementAutomationPeer.FromElement(ReachHeadline)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    private async void ReachConfirm_Click(object sender, RoutedEventArgs e) => await Reach.ConfirmAsync();
    private void ReachCancel_Click(object sender, RoutedEventArgs e) => Reach.CancelConfirm();

    private void ReachCopy_Click(object sender, RoutedEventArgs e)
    {
        try { Clipboard.SetText(Reach.AsText()); ViewModel.StatusText = "Copied the reachability result."; } catch { /* clipboard busy */ }
    }

    // Shows a hop's resource on the diagram: selects its subnet (or a NIC's subnet), then switches to the Diagram tab.
    private void HopShow_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string id } && ViewModel.SubnetIdOf(id) is { } subnetId)
            ShowSubnetOnDiagram(subnetId);
        Tabs.SelectedIndex = 0;
    }

    // The diagram panel's "Show in Exposure": opens Exposure with that way in selected.
    private void ShowExposure_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { DataContext: ExposureRow row }) return;
        Exposure.OnlyUnfiltered = false;
        Exposure.Selected = row;
        Tabs.SelectedItem = ExposureTab;
    }

    // Exposure summary figures: each opens the list behind its number.
    private void ExposureAll_Click(object sender, RoutedEventArgs e) => Exposure.OnlyUnfiltered = false;
    private void ExposureUnfiltered_Click(object sender, RoutedEventArgs e) => Exposure.OnlyUnfiltered = true;
    private void ExposureBypass_Click(object sender, RoutedEventArgs e)
    {
        ViewModel.EgressOnlyIssues = true;
        Tabs.SelectedItem = EgressTab;
    }

    private void ExposureCopy_Click(object sender, RoutedEventArgs e)
    {
        try { Clipboard.SetText(Exposure.AsText()); ViewModel.StatusText = "Copied the internet exposure list."; } catch { /* clipboard busy */ }
    }

    private void GuardCell_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: GuardCellRow cell }) Guard.Selected = cell;
    }

    private async void GuardCsv_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Snapshot is null) return;
        if (Save("CSV (*.csv)|*.csv", "guardrails.csv") is { } f)
        {
            await File.WriteAllTextAsync(f, await Guard.CsvAsync(), new System.Text.UTF8Encoding(true));
            Done(f);
        }
    }

    // ----- IP addresses and orphans (snapshot only) -----

    private async void IpCheck_Click(object sender, RoutedEventArgs e)
    {
        await IpPlan.CheckAsync();
        UIElementAutomationPeer.FromElement(IpCheckResult)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    private void IpProposed_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        IpCheck_Click(sender, e);
        e.Handled = true;
    }

    // Double-click or Enter on a subnet-use row shows that subnet on the diagram.
    private void UsageGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (UsageGrid.SelectedItem is not UsageRow row) return;
        ShowSubnetOnDiagram(row.SubnetId);
        Tabs.SelectedIndex = 0;
    }

    private void UsageGrid_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || UsageGrid.SelectedItem is not UsageRow) return;
        UsageGrid_DoubleClick(sender, null!);
        e.Handled = true;
    }

    // ----- Access tab -----

    private async void AccessScan_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new ScanResourceWindow(ViewModel) { Owner = this };
        if (dlg.ShowDialog() != true)
        {
            if (dlg.SaveScript) AccessScript_Click(sender, e);
            return;
        }
        _scanCts?.Dispose();
        _scanCts = new CancellationTokenSource();
        await ViewModel.ScanResourceAccessAsync(_scanCts.Token, subscriptionIds: dlg.SubscriptionIds.Count > 0 ? dlg.SubscriptionIds : null, managementGroup: dlg.ManagementGroup);
    }

    // Scan Entra: tenant level, so no subscription is chosen or read.
    // Scan Entra: pick one or more tenants; each is read in turn into its own identity snapshot.
    private async void EntraScan_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new ScanEntraWindow(ViewModel) { Owner = this };
        if (dlg.ShowDialog() != true)
        {
            if (dlg.SaveScript) AccessScript_Click(sender, e);
            return;
        }
        _scanCts?.Dispose();
        _scanCts = new CancellationTokenSource();
        if (dlg.Tenants.Count == 0) await ViewModel.ScanEntraAsync(_scanCts.Token);
        else await ViewModel.ScanEntraAsync(dlg.Tenants, _scanCts.Token);
    }

    private void StopActivity_Click(object sender, RoutedEventArgs e) => Access.StopActivity();

    private void AccessCopy_Click(object sender, RoutedEventArgs e)
    {
        try { Clipboard.SetText(Access.AsText()); ViewModel.StatusText = "Copied the access list."; } catch { /* clipboard busy */ }
    }

    private void WorkspacesRefresh_Click(object sender, RoutedEventArgs e) => Access.RefreshWorkspaces();
    // Pressing Read disables it, so focus moves to Stop for the run and back to Read when it ends.
    private async void ReadAll_Click(object sender, RoutedEventArgs e)
    {
        var run = Access.ReadAll();
        await Dispatcher.InvokeAsync(() => StopReadAllButton.Focus(), System.Windows.Threading.DispatcherPriority.Input);
        await run;
        ReadAllButton.Focus();
    }
    private void StopReadAll_Click(object sender, RoutedEventArgs e) => Access.StopReadAll();

    private async void AccessCsv_Click(object sender, RoutedEventArgs e)
    {
        var view = Access.View;
        Access.CaptureCsvScope();
        if (await Task.Run(() => Access.ViewCsv(view)) is not { } csv) return;
        if (Save("CSV (*.csv)|*.csv", csv.Name) is { } f)
        {
            await File.WriteAllTextAsync(f, csv.Csv, new System.Text.UTF8Encoding(true));
            Done(f);
        }
    }

    // The standalone Access collection script: every choice is a parameter, so it runs without AzScope.
    private async void AccessScript_Click(object sender, RoutedEventArgs e)
    {
        if (Save("PowerShell script (*.ps1)|*.ps1", AzScope.Core.Access.AccessCollectionScript.FileName) is not { } f) return;
        try
        {
            await File.WriteAllTextAsync(f, MainViewModel.AccessScriptText(), new System.Text.UTF8Encoding(true));
            ViewModel.StatusText = $"Saved {f}. Read it, then run: pwsh ./{Path.GetFileName(f)} -Subscription <id>. Import the zip it writes with Open, Import offline collection.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { ViewModel.StatusText = $"Could not save the script: {ex.Message}"; }
    }

    // Opens the scope's Access control page (or the Entra admin center) in the browser. Viewing only: the link never changes anything.
    private void AccessPortal_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not string url
            || !(url.StartsWith("https://portal.azure.com/", StringComparison.Ordinal) || url.StartsWith("https://entra.microsoft.com/", StringComparison.Ordinal))) return;
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true }); }
        catch (Exception ex) { ViewModel.StatusText = $"Could not open the portal: {ex.Message}"; }
    }

    private void OrphansCopy_Click(object sender, RoutedEventArgs e)
    {
        try { Clipboard.SetText(Orphans.AsText()); ViewModel.StatusText = "Copied the unused resources list."; } catch { /* clipboard busy */ }
    }

    // Re-reads the selected subnet's resources from Azure (GET only) and keeps the selection.
    private async void RefreshSubnet_Click(object sender, RoutedEventArgs e)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        await ViewModel.RefreshSelectedSubnetAsync(cts.Token);
    }

    // Enter on an Egress row does what a double-click does: show that subnet on the diagram.
    private void EgressGrid_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || EgressGrid.SelectedItem is not EgressRow) return;
        EgressGrid_DoubleClick(sender, null!);
        e.Handled = true;
    }

    private void EgressGrid_DoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (EgressGrid.SelectedItem is EgressRow row)
        {
            ShowSubnetOnDiagram(row.SubnetId);
            Tabs.SelectedIndex = 0;
        }
    }

    /// <summary>A grid inside a scrolling panel: pass the mouse wheel to the panel, so scrolling doesn't stop over the grid.</summary>
    private void NestedGrid_PreviewMouseWheel(object sender, System.Windows.Input.MouseWheelEventArgs e)
    {
        if (e.Handled || sender is not UIElement grid || VisualTreeHelper.GetParent(grid) is not UIElement parent) return;
        e.Handled = true;
        parent.RaiseEvent(new System.Windows.Input.MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = MouseWheelEvent, Source = grid });
    }
}
