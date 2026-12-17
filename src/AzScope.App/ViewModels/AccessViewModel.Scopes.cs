using System.Collections.ObjectModel;
using AzScope.Core.Access;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.ViewModels;

/// <summary>
/// One scope in the By resource tree. Children are made when it's first expanded, so a subscription with thousands of
/// resources costs nothing until it's opened.
/// </summary>
public sealed partial class ScopeNodeVm : ObservableObject
{
    private static readonly ScopeNode PlaceholderNode = new() { Name = "…" };
    private readonly AccessViewModel? _owner;
    private readonly HashSet<ScopeNode>? _only;
    private bool _filled;

    public ScopeNode Node { get; }
    public string Name => Node.Name;
    public string Type => Node.Level switch { ScopeLevel.Subscription or ScopeLevel.ResourceGroup => "", _ => Node.Type };
    /// <summary>"3" when three role assignments are made here or below; empty when none are.</summary>
    public string CountText => Node.DirectBelow > 0 ? Node.DirectBelow.ToString(System.Globalization.CultureInfo.CurrentCulture) : "";
    public string CountTip => Node.Direct == Node.DirectBelow
        ? $"{Node.Direct} role assignment{(Node.Direct == 1 ? "" : "s")} made here"
        : $"{Node.Direct} role assignment{(Node.Direct == 1 ? "" : "s")} made here, {Node.DirectBelow} here and below";
    public string AutomationName => $"{AccessIds.LevelText(Node.Level)} {Name}{(Type.Length > 0 ? $", {Type}" : "")}{(CountText.Length > 0 ? $", {CountTip}" : "")}";
    public ObservableCollection<ScopeNodeVm> Children { get; } = [];
    [ObservableProperty] private bool _isExpanded;
    [ObservableProperty] private bool _isSelected;

    /// <param name="only">While finding: the scopes to show (the matches and the scopes above them); null shows every child.</param>
    public ScopeNodeVm(ScopeNode node, AccessViewModel? owner, HashSet<ScopeNode>? only = null)
    {
        Node = node;
        _owner = owner;
        _only = only;
        if (only is not null && node.Children.Any(only.Contains))
        {
            Fill();
            _isExpanded = true;
        }
        else if (node.Children.Count > 0 && owner is not null) Children.Add(new ScopeNodeVm(PlaceholderNode, null));
    }

    private void Fill()
    {
        _filled = true;
        Children.Clear();
        foreach (var c in Node.Children)
        {
            // Below a match the subtree shows whole; above one only the path to it.
            if (_only is not null && Node.Children.Any(_only.Contains) && !_only.Contains(c)) continue;
            Children.Add(new ScopeNodeVm(c, _owner, _only is not null && _only.Contains(c) && c.Children.Any(_only.Contains) ? _only : null));
        }
    }

    partial void OnIsExpandedChanged(bool value)
    {
        if (value && !_filled) Fill();
    }

    partial void OnIsSelectedChanged(bool value)
    {
        if (value) _owner?.SelectScope(this);
    }
}

public sealed partial class AccessViewModel
{
    private AccessScopes? _scopes;
    private List<AccessItemRow> _effective = [];
    private Dictionary<string, AccessRow> _rowsById = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _scopeWork, _findWork;

    /// <summary>The By resource tree: subscriptions, then resource groups, resources and child resources.</summary>
    public ObservableCollection<ScopeNodeVm> ScopeRoots { get; } = [];
    public bool ShowByResource { get => View == AccessView.ByResource; set { if (value) View = AccessView.ByResource; } }
    /// <summary>Find a resource group or resource by name, type or id.</summary>
    [ObservableProperty] private string _scopeSearch = "";
    [ObservableProperty] private ScopeNodeVm? _selectedScope;
    /// <summary>Above the effective access grid: the selected scope, and how many assignments apply there.</summary>
    [ObservableProperty] private string _scopeTitle = "";
    [ObservableProperty] private string _scopeSummary = "";
    /// <summary>Under the tree: how many scopes it holds, or how many the find matched.</summary>
    [ObservableProperty] private string _scopeStatus = "";
    public bool HasScopes => ScopeRoots.Count > 0;

    public const string ByResourceCaveat = "Effective access is every role assignment made at this scope or above it. Deny assignments and role conditions aren't evaluated (a condition shows on its assignment), and a role given to a group applies to everyone in it (select the row to see them).";

    partial void OnScopeSearchChanged(string value) => FindScopes();
    partial void OnSelectedScopeChanged(ScopeNodeVm? value) => OnPropertyChanged(nameof(HasSelectedScope));
    public bool HasSelectedScope => SelectedScope is not null;
    private ScopeNodeVm? _csvScope;
    /// <summary>Takes the selected scope on the UI thread, for an export that then runs in the background.</summary>
    public void CaptureCsvScope() => _csvScope = SelectedScope;

    /// <summary>Called by the tree when a scope is selected: work out what applies there, off the UI thread.</summary>
    internal async void SelectScope(ScopeNodeVm vm)
    {
        SelectedScope = vm;
        var scopes = _scopes;
        if (scopes is null) return;
        _scopeWork?.Cancel();
        var cts = _scopeWork = new CancellationTokenSource();
        var rowsById = _rowsById;
        var report = _loadedAccess as AccessReport;
        try
        {
            var (rows, direct, denies) = await Task.Run(() =>
            {
                var list = scopes.Effective(vm.Node.Scope);
                return (list.Select(e => EffectiveRow(e, rowsById, report)).Where(r => r is not null).Select(r => r!).ToList(), list.Count(e => e.Direct),
                    scopes.Denies(vm.Node.Scope));
            }, cts.Token);
            if (cts.IsCancellationRequested || !ReferenceEquals(_scopes, scopes)) return;
            _effective = rows;
            ScopeTitle = vm.Node.Level is ScopeLevel.Subscription or ScopeLevel.ResourceGroup ? $"{AccessIds.LevelText(vm.Node.Level)} {vm.Name}" : $"{vm.Name} · {vm.Node.Type}";
            var inherited = rows.Count - direct;
            ScopeSummary = rows.Count == 0
                ? "No role assignment applies here that this scan could read."
                : $"{rows.Count} role assignment{(rows.Count == 1 ? "" : "s")} appl{(rows.Count == 1 ? "ies" : "y")} here: {direct} direct, {inherited} inherited.";
            ScopeSummary += AccessScopes.DenyText(denies, rows.Count > 0);
            if (View == AccessView.ByResource) ApplyFilter();
        }
        catch (OperationCanceledException) { }
        finally { if (ReferenceEquals(_scopeWork, cts)) _scopeWork = null; cts.Dispose(); }
    }

    private static AccessItemRow? EffectiveRow(EffectiveAccess e, Dictionary<string, AccessRow> rowsById, AccessReport? r)
    {
        if (r is null || !rowsById.TryGetValue(e.Assignment.Id, out var x)) return null;
        return new AccessItemRow(x.RiskText, x.RiskRank, $"{x.Principal}: {x.Role}", x.Principal, x.PrincipalKind, x.Role, x.RoleKind, x.Level, x.ScopeName,
            AccessRows.ScopeChain(x.Assignment, r), e.Direct ? "Direct" : $"Inherited from {e.From}", x.State, x.Subscriptions,
            x.Why.Length > 0 ? x.Why : "Not flagged.", "", x.PortalUrl, string.Join(",", x.Assignment.SubscriptionIds),
            InheritanceLabel: "Direct or inherited", ScopeLabel: "Assigned at",
            Members: MembersFor(r, x.Assignment.PrincipalId, x.PrincipalKind), MembersHeader: MembersHeaderFor(r, x.Assignment.PrincipalId, x.PrincipalKind));
    }

    /// <summary>The tree's roots for the chosen subscription, or the matches of the find box and the scopes above them.</summary>
    private async void FindScopes()
    {
        var scopes = _scopes;
        var keep = SelectedScope?.Node.Scope;
        ScopeRoots.Clear();
        OnPropertyChanged(nameof(HasScopes));
        if (scopes is null) { ScopeStatus = ""; return; }
        var subs = SubscriptionPicker.SelectedIds;
        bool InSub(ScopeNode n) => subs is null || subs.Any(id => n.Scope.StartsWith($"/subscriptions/{id}", StringComparison.OrdinalIgnoreCase));
        var q = ScopeSearch.Trim();
        if (q.Length == 0)
        {
            foreach (var n in scopes.Roots.Where(InSub)) ScopeRoots.Add(new ScopeNodeVm(n, this));
            if (ScopeRoots.Count == 1) ScopeRoots[0].IsExpanded = true;
            ScopeStatus = $"{scopes.ScopeCount:N0} scope{(scopes.ScopeCount == 1 ? "" : "s")}.";
        }
        else
        {
            _findWork?.Cancel();
            var cts = _findWork = new CancellationTokenSource();
            HashSet<ScopeNode> only;
            List<ScopeNode> roots;
            int found;
            bool more;
            try
            {
                (only, roots, found, more) = await Task.Run(() =>
                {
                    var (matches, more) = scopes.Find(q);
                    matches = matches.Where(InSub).ToList();
                    var only = new HashSet<ScopeNode>();
                    foreach (var m in matches)
                        for (var n = m; n is not null && only.Add(n); n = n.Parent) { }
                    return (only, scopes.Roots.Where(only.Contains).ToList(), matches.Count, more);
                }, cts.Token);
            }
            catch (OperationCanceledException) { return; }
            finally { if (ReferenceEquals(_findWork, cts)) _findWork = null; }
            if (cts.IsCancellationRequested || !ReferenceEquals(_scopes, scopes) || ScopeSearch.Trim() != q) return;
            foreach (var n in roots) ScopeRoots.Add(new ScopeNodeVm(n, this, only));
            ScopeStatus = found == 0 ? "No scope matches." : more ? $"The first {found:N0} matches. Type more to narrow them." : $"{found:N0} match{(found == 1 ? "" : "es")}.";
        }
        OnPropertyChanged(nameof(HasScopes));
        // Keep the selected scope if it is still in the tree; otherwise select the first root.
        var again = keep is null ? null : FindVm(ScopeRoots, keep);
        (again ?? ScopeRoots.FirstOrDefault())?.SetSelected();
    }

    private static ScopeNodeVm? FindVm(IEnumerable<ScopeNodeVm> list, string scope)
    {
        foreach (var vm in list)
        {
            if (vm.Node.Scope.Equals(scope, StringComparison.OrdinalIgnoreCase)) return vm;
            if (vm.IsExpanded && FindVm(vm.Children, scope) is { } found) return found;
        }
        return null;
    }

    /// <summary>The selected scope's effective access as CSV, and a file name for it.</summary>
    /// <param name="vm">The scope captured on the UI thread before the export runs in the background.</param>
    public (string Name, string Csv)? ScopeCsv(ScopeNodeVm? vm)
    {
        if (_scopes is not { } scopes || vm is null) return null;
        var name = string.Concat(vm.Name.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '-'));
        return ($"access-effective-{name}.csv", scopes.Csv(vm.Node.Scope));
    }

    /// <summary>Rebuilt with the rest of the page: the scope tree for this snapshot, kept on the same scope where it still exists.</summary>
    private void ShowScopes(AccessScopes? scopes, Dictionary<string, AccessRow> rowsById)
    {
        _scopes = scopes;
        _rowsById = rowsById;
        _effective = [];
        FindScopes();
    }
}

public static class ScopeNodeVmExtensions
{
    /// <summary>Selects a node so the tree and the effective access grid follow it.</summary>
    public static void SetSelected(this ScopeNodeVm vm)
    {
        if (vm.IsSelected) vm.IsSelected = false;
        vm.IsSelected = true;
    }
}
