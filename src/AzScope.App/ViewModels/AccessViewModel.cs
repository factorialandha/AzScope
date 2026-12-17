using System.Collections.ObjectModel;
using AzScope.Core.Access;
using AzScope.Core.Model;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.ViewModels;

/// <summary>One row of the Access tab: a finding, or an assignment, with what the detail panel shows.</summary>
public sealed record AccessItemRow(
    string Risk, int RiskRank, string Title, string Principal, string PrincipalKind, string Role, string RoleKind,
    string Level, string ScopeName, string ScopeChain, string Inheritance, string State, string Subscriptions,
    string Why, string Code, string? PortalUrl, string SubscriptionIds,
    string PrincipalLabel = "Principal", string RoleLabel = "Role", string ScopeLabel = "Scope", string InheritanceLabel = "Inherited or direct",
    string StateLabel = "PIM", string AppliesLabel = "Applies to", string PortalText = "Show in the Azure portal",
    string PrincipalId = "", bool AuditPending = false, string Evidence = "", IReadOnlyList<EvidenceLine>? EvidenceLines = null,
    IReadOnlyList<RolePermissions>? RolePermissions = null, IReadOnlyList<GroupMemberLine>? Members = null, string MembersHeader = "")
{
    /// <summary>The detail panel's member list, when the principal is a group whose members were read.</summary>
    public IReadOnlyList<GroupMemberLine> MemberLines => Members ?? [];
    public bool HasMembers => Members is not null;
    /// <summary>The detail panel's role permissions: each role held or needed, with what it can do and its tier.</summary>
    public IReadOnlyList<RolePermissions> RolePermissionGroups => RolePermissions ?? [];
    public bool HasRolePermissions => RolePermissions is { Count: > 0 };
    /// <summary>The detail panel's "why" grid: each change and the role it needs.</summary>
    public IReadOnlyList<EvidenceLine> WhyLines => EvidenceLines ?? [];
    public bool HasEvidence => Evidence.Length > 0;
    public bool HasPortalUrl => PortalUrl is not null;
    public bool HasSubscriptions => Subscriptions.Length > 0;
    public string PrincipalLine => PrincipalKind.Length > 0 ? $"{Principal} · {PrincipalKind}" : Principal;
    public string RoleLine => RoleKind.Length > 0 ? $"{Role} · {RoleKind}" : Role;
    public bool HasRisk => Risk.Length > 0;
}

/// <summary>Which list the Access tab shows.</summary>
public enum AccessView { Findings, Assignments, EntraRoles, ConditionalAccess, LeastPrivilege, Pim, CaGaps, AuthMethods, ByResource }

/// <summary>One kind of change a person made, from their audit log, for the table in the detail panel.</summary>
public sealed record ActivityLine(string Activity, int Count, string Last, string WouldNeed);

/// <summary>
/// The Access tab: risky findings, every Azure role assignment, Entra roles, or Conditional Access, for the open snapshot. Built from the
/// snapshot only; "Scan identity" (in <see cref="MainViewModel.ScanIdentityAsync"/>) is what reads Azure.
/// </summary>
public sealed partial class AccessViewModel(MainViewModel main) : ObservableObject
{
    public const string NoData = "Nothing has been read yet. Scan resource access to read Azure role assignments, or Scan Entra to read roles, PIM and Conditional Access, as you and read-only.";
    public const string NoSnapshot = "Scan resource access to see who can reach each Azure resource, or Scan Entra for roles, PIM and Conditional Access. Both read as you, read-only, separately from the network scan.";
    public const string NoEntra = "Entra wasn't read in this scan. Scan Entra to read roles, PIM, Conditional Access and authentication methods at tenant level. No subscription is needed.";

    private List<AccessItemRow> _findings = [];
    private List<AccessItemRow> _assignments = [];
    private List<AccessItemRow> _entra = [];
    private List<AccessItemRow> _policies = [];
    private List<AccessItemRow> _leastPrivilege = [];
    private List<AccessItemRow> _caGaps = [];
    private List<AccessItemRow> _authMethods = [];
    private List<AccessItemRow> _pim = [];
    private CancellationTokenSource? _lookup;
    private object? _loadedFor;
    private object? _loadedAccess;

    [ObservableProperty] private bool _hasAccess;
    [ObservableProperty] private string _headline = NoSnapshot;
    [ObservableProperty] private string _emptyText = NoSnapshot;
    [ObservableProperty] private string _warning = "";
    [ObservableProperty] private AccessView _view = AccessView.Findings;
    /// <summary>True on the Entra page, false on the Resource access page. Each page has its own tabs and its own findings.</summary>
    [ObservableProperty] private bool _entraPage;
    private AccessView _resourceView = AccessView.Findings, _entraView = AccessView.Findings;
    private string _resourceHeadline = NoSnapshot, _entraHeadline = NoSnapshot;
    private string _resourceWarning = "", _entraWarning = "";
    private List<string> _resourceNotes = [], _entraNotes = [];
    [ObservableProperty] private bool _hasEntra;
    [ObservableProperty] private bool _hasLeastPrivilege;
    [ObservableProperty] private bool _hasPim;
    /// <summary>The caveat shown above the Least privilege grid: where the suggestions come from and how much history.</summary>
    [ObservableProperty] private string _leastPrivilegeCaveat = "";
    [ObservableProperty] private string _search = "";
    [ObservableProperty] private AccessItemRow? _selected;
    /// <summary>A selected person's audit log is being read.</summary>
    [ObservableProperty] private bool _isLoadingActivity;
    /// <summary>"Reading what they changed…", or why their audit log couldn't be read. Empty when there's nothing to say.</summary>
    [ObservableProperty] private string _activityStatus = "";

    /// <summary>How long a selection must rest before its audit log is read, so arrowing down a list doesn't read every row.</summary>
    public static TimeSpan LookupDelay { get; set; } = TimeSpan.FromMilliseconds(400);

    /// <summary>What the selected person changed, one line per kind of change (Users view).</summary>
    public ObservableCollection<ActivityLine> SelectedActivities { get; } = [];

    public ObservableCollection<AccessItemRow> Rows { get; } = [];
    private SubscriptionPicker? _subscriptionPicker;
    /// <summary>Subscriptions whose assignments the Resource access page shows. Tick several; none ticked shows every subscription.</summary>
    public SubscriptionPicker SubscriptionPicker => _subscriptionPicker ??= HookPicker(new SubscriptionPicker());
    private SubscriptionPicker HookPicker(SubscriptionPicker p) { p.Changed += OnSubscriptionsPicked; return p; }
    public ObservableCollection<string> Notes { get; } = [];
    public bool HasNotes => Notes.Count > 0;
    public bool HasWarning => Warning.Length > 0;
    public bool HasSelection => Selected is not null;
    // One bool per radio button; setting one to true picks that view.
    public bool ShowFindings { get => View == AccessView.Findings; set { if (value) View = AccessView.Findings; } }
    public bool ShowAssignments { get => View == AccessView.Assignments; set { if (value) View = AccessView.Assignments; } }
    public bool ShowEntraRoles { get => View == AccessView.EntraRoles; set { if (value) View = AccessView.EntraRoles; } }
    public bool ShowConditionalAccess { get => View == AccessView.ConditionalAccess; set { if (value) View = AccessView.ConditionalAccess; } }
    public bool ShowLeastPrivilege { get => View == AccessView.LeastPrivilege; set { if (value) View = AccessView.LeastPrivilege; } }
    public bool ShowPim { get => View == AccessView.Pim; set { if (value) View = AccessView.Pim; } }
    public bool ShowCaGaps { get => View == AccessView.CaGaps; set { if (value) View = AccessView.CaGaps; } }
    public bool ShowAuthMethods { get => View == AccessView.AuthMethods; set { if (value) View = AccessView.AuthMethods; } }
    /// <summary>Conditional Access was read, so its gaps against Microsoft's baseline can be shown.</summary>
    [ObservableProperty] private bool _hasCaGaps;
    /// <summary>The authentication methods policy or registration report was read.</summary>
    [ObservableProperty] private bool _hasAuthMethods;
    /// <summary>Above the authentication methods table: who can do MFA, and which methods are on.</summary>
    [ObservableProperty] private string _authMethodsSummary = "";
    /// <summary>The Findings, Azure assignments and Entra roles views share one grid; the other two have their own columns.</summary>
    /// <summary>The heading over the page's content: the name of the open tab.</summary>
    public string ViewTitle => View switch
    {
        AccessView.Assignments => "All assignments",
        AccessView.ByResource => "Access by resource",
        AccessView.EntraRoles => "Entra roles",
        AccessView.ConditionalAccess => "Conditional Access",
        AccessView.LeastPrivilege => "Users",
        AccessView.CaGaps => "Conditional Access gaps",
        AccessView.AuthMethods => "Authentication methods",
        AccessView.Pim => EntraPage ? "PIM" : "PIM for resources",
        _ => EntraPage ? "Entra overview" : "Resource access findings",
    };

    /// <summary>The Resource access tab strip: Findings, By resource, All assignments, PIM for resources.</summary>
    private static readonly AccessView[] ResourceTabOrder = [AccessView.Findings, AccessView.ByResource, AccessView.Assignments, AccessView.Pim];
    public int ResourceViewIndex
    {
        get => Math.Max(0, Array.IndexOf(ResourceTabOrder, View));
        set { if (!EntraPage && value >= 0) View = value < ResourceTabOrder.Length ? ResourceTabOrder[value] : AccessView.Findings; }
    }

    /// <summary>The Entra tab strip: Overview, Entra roles, PIM, Conditional Access, Conditional Access gaps, Authentication methods, Users.</summary>
    private static readonly AccessView[] EntraTabs = [AccessView.Findings, AccessView.EntraRoles, AccessView.Pim, AccessView.ConditionalAccess, AccessView.CaGaps, AccessView.AuthMethods, AccessView.LeastPrivilege];
    public int EntraViewIndex
    {
        get => Math.Max(0, Array.IndexOf(EntraTabs, View));
        set { if (EntraPage && value >= 0) View = value < EntraTabs.Length ? EntraTabs[value] : AccessView.Findings; }
    }

    /// <summary>The subscription filter only means something for Azure resources.</summary>
    public bool ShowSubscriptionFilter => !EntraPage;
    /// <summary>What the page reads and how, under its content.</summary>
    public string FooterText => EntraPage
        ? "Entra roles, PIM settings and Conditional Access for the tenant, read as you with GET only. No subscription is needed. Nothing in the directory changes. Can't sign in here?"
        : "Azure role assignments at, above and below each subscription, down to each resource, read as you with GET only. Select a group to see who is in it. Nothing in Azure changes. Can't sign in here?";
    /// <summary>PIM-eligible Entra role assignments (Entra page) and Azure resource ones (Resource access page).</summary>
    [ObservableProperty] private bool _hasEntraPim;
    [ObservableProperty] private bool _hasResourcePim;
    private static bool IsEntraRow(AccessItemRow r) => r.Level == "Entra ID";
    public bool ShowMainGrid => View is AccessView.Findings or AccessView.Assignments or AccessView.EntraRoles or AccessView.Pim;

    partial void OnSelectedChanged(AccessItemRow? value)
    {
        OnPropertyChanged(nameof(HasSelection));
        ShowActivities(value);
        LookUpSelected(value);
    }
    partial void OnWarningChanged(string value) => OnPropertyChanged(nameof(HasWarning));
    partial void OnViewChanged(AccessView value)
    {
        foreach (var n in new[] { nameof(ShowFindings), nameof(ShowAssignments), nameof(ShowEntraRoles), nameof(ShowConditionalAccess), nameof(ShowLeastPrivilege), nameof(ShowPim), nameof(ShowCaGaps), nameof(ShowAuthMethods), nameof(ShowByResource), nameof(ShowMainGrid), nameof(ResourceViewIndex), nameof(EntraViewIndex), nameof(ViewTitle) }) OnPropertyChanged(n);
        if (EntraPage) _entraView = value; else _resourceView = value;
        ApplyFilter();
    }

    partial void OnEntraPageChanged(bool value)
    {
        OnPropertyChanged(nameof(ShowSubscriptionFilter));
        OnPropertyChanged(nameof(FooterText));
        Headline = value ? _entraHeadline : _resourceHeadline;
        ShowPageNotes();
        var next = value ? _entraView : _resourceView;
        if (View == next) { OnViewChanged(next); return; }   // same view on both pages (Findings): still refilter for this page
        View = next;
    }
    partial void OnSearchChanged(string value) => ApplyFilter();
    private void OnSubscriptionsPicked()
    {
        FindScopes();
        ApplyFilter();
    }

    /// <summary>Rebuilds when another snapshot opens or its access data changes. The work runs off the UI thread.</summary>
    public async void Refresh(bool force = false) => await RefreshAsync(force);

    /// <summary>The same, awaitable: Read all waits for each rebuild before reading the next person, so nothing reads the activity list while it grows.</summary>
    public async Task RefreshAsync(bool force = false)
    {
        var snap = main.Identity;
        var access = snap?.Access;
        if (!force && ReferenceEquals(snap, _loadedFor) && ReferenceEquals(access, _loadedAccess)) return;
        // Another tenant: its Log Analytics workspaces are its own, so the picker starts over.
        var tenant = snap is null ? "" : MainViewModel.TenantOf(snap);
        if (!tenant.Equals(_workspaceTenant, StringComparison.OrdinalIgnoreCase))
        {
            _workspaceTenant = tenant;
            _workspaceListing = null;
            Workspaces.Clear();
            SelectedWorkspace = null;
            WorkspaceStatus = "";
            ReadAllStatus = "";
            if (UseWorkspace && snap is not null) LoadWorkspaces();
        }
        (_loadedFor, _loadedAccess) = (snap, access);
        HasAccess = access is not null;
        if (access is null)
        {
            _findings = []; _assignments = []; _entra = []; _policies = []; _leastPrivilege = []; _pim = []; _caGaps = []; _authMethods = [];
            HasEntra = false; HasLeastPrivilege = false; HasPim = false; HasEntraPim = false; HasResourcePim = false; HasCaGaps = false; HasAuthMethods = false;
            AuthMethodsSummary = "";
            ShowScopes(null, new Dictionary<string, AccessRow>(StringComparer.OrdinalIgnoreCase));
            _resourceHeadline = _entraHeadline = snap is null ? NoSnapshot : NoData;
            Headline = _resourceHeadline;
            Warning = "";
            Notes.Clear(); OnPropertyChanged(nameof(HasNotes));
            SubscriptionPicker.Clear();
            ApplyFilter();
            return;
        }
        Built built;
        var workspace = UseWorkspace;
        try { built = await Task.Run(() => Build(access, workspace)); }
        catch (Exception ex) { Headline = $"Could not build the access view: {ex.Message}"; return; }
        if (!ReferenceEquals(main.Identity, snap) || !ReferenceEquals(snap?.Access, access)) return;   // something newer opened meanwhile
        (_findings, _assignments, _entra, _policies, _leastPrivilege, _pim, _caGaps, _authMethods, var scopes, var rowsById) = built;
        HasEntra = access.Entra is not null;
        HasCaGaps = access.Entra is { ConditionalAccessRead: true };
        HasAuthMethods = access.Entra is { } am && (am.RegistrationRead || am.AuthMethodsPolicyRead);
        AuthMethodsSummary = access.Entra is { } ams && HasAuthMethods ? AuthMethodsText(ams) : "";
        // The audit log is read per person when they're selected, so the view is there until the log is refused.
        HasLeastPrivilege = access.Entra is { RolesRead: true, AuditRead: not false } && _leastPrivilege.Count > 0;
        HasPim = _pim.Count > 0;
        HasEntraPim = _pim.Any(IsEntraRow);
        HasResourcePim = _pim.Any(r => !IsEntraRow(r));
        LeastPrivilegeCaveat = access.Entra is not { RolesRead: true } au ? ""
            : workspace
                ? $"From the AuditLogs table of the chosen Log Analytics workspace, for up to {AuditLookup.WorkspaceDays} days (or what it keeps). Select a person to read theirs; the Changes column says which source and window each row came from. Reads aren't logged, so a smaller role is a suggestion to check, not a change to make."
            : au.AuditRead == true
                ? $"From the directory audit log for {au.AuditWindowText()}{(au.AuditSince is { } since && !au.AuditLooksShort() ? $", since {since.ToLocalTime():dd MMM yyyy}" : "")}. Select a person to read theirs. Reads aren't logged, so a smaller role is a suggestion to check, not a change to make."
                : "Select a person to read what they changed from the directory audit log. Reads aren't logged, so a smaller role is a suggestion to check, not a change to make.";
        if ((!HasEntra && _entraView is AccessView.EntraRoles or AccessView.ConditionalAccess) || (!HasLeastPrivilege && _entraView == AccessView.LeastPrivilege) || (!HasEntraPim && _entraView == AccessView.Pim)
            || (!HasCaGaps && _entraView == AccessView.CaGaps) || (!HasAuthMethods && _entraView == AccessView.AuthMethods)) _entraView = AccessView.Findings;
        if (!HasResourcePim && _resourceView == AccessView.Pim) _resourceView = AccessView.Findings;
        var pageView = EntraPage ? _entraView : _resourceView;
        if (View != pageView) View = pageView;
        // Each page says when its own half was read: a rescan of one doesn't make the other look new.
        string When(DateTimeOffset? at) => $"{access.Source}, {(at ?? access.CollectedAt).ToLocalTime():dd MMM yyyy HH:mm}.";
        int rbacFindings = AccessAnalyzer.ResourceFindings(access).Count();
        var eligible = access.Assignments.Count(a => a.State == AssignmentState.Eligible);
        _resourceHeadline = access.Subscriptions.Count == 0 && access.RbacScannedAt is null ? NoResources
            : $"{access.Assignments.Count} role assignment{(access.Assignments.Count == 1 ? "" : "s")}{(eligible > 0 ? $" ({eligible} PIM-eligible)" : "")} across {access.Subscriptions.Count} subscription{(access.Subscriptions.Count == 1 ? "" : "s")} · {rbacFindings} finding{(rbacFindings == 1 ? "" : "s")}. {When(access.RbacScannedAt)}";
        _entraHeadline = access.Entra is null ? NoEntra : $"{EntraAnalyzer.Summary(access)}. {When(access.EntraScannedAt)}";
        Headline = EntraPage ? _entraHeadline : _resourceHeadline;
        _resourceWarning = MissingAccessText(access, entra: false);
        _entraWarning = MissingAccessText(access, entra: true);
        _resourceNotes = access.ResourceNotes().Where(w => !(access.Subscriptions.Count == 0 && w.StartsWith("Tenant only", StringComparison.Ordinal))).ToList();
        _entraNotes = [.. access.EntraNotes()];
        ShowPageNotes();
        // Subscriptions ticked before stay ticked when the same tenant's data is refreshed.
        SubscriptionPicker.Load(access.Subscriptions.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).Select(s => (s.Id, s.Name.Length > 0 ? s.Name : s.Id)), keepTicks: true);
        ShowScopes(scopes, rowsById);
        ApplyFilter();
    }

    /// <summary>What the sign-in couldn't read, for the warning strip: the directory, or PIM where it has no licence.</summary>
    /// <summary>The page's notes and warning strip.</summary>
    private void ShowPageNotes()
    {
        Warning = EntraPage ? _entraWarning : _resourceWarning;
        Notes.Clear();
        foreach (var w in EntraPage ? _entraNotes : _resourceNotes) Notes.Add(w);
        OnPropertyChanged(nameof(HasNotes));
    }

    public const string NoResources = "Resource access wasn't read in this scan. Scan resource access to read Azure role assignments by subscription or management group.";

    /// <param name="entra">Null for everything, true for the Entra page's part, false for resource access.</param>
    public static string MissingAccessText(AccessReport r, bool? entra = null)
    {
        var parts = new List<string>();
        if (entra == true) { AddEntra(r, parts); return string.Join(" ", parts); }
        if (!r.DirectoryRead) parts.Add(r.DirectoryNote ?? "The directory (Microsoft Graph) couldn't be read, so principals show by id.");
        var noPim = r.Subscriptions.Where(s => s.AssignmentsRead && !s.PimRead).Select(s => s.Name).ToList();
        if (noPim.Count > 0) parts.Add($"PIM eligibility couldn't be read in {string.Join(", ", noPim.Take(3))}{(noPim.Count > 3 ? $" and {noPim.Count - 3} more" : "")}. It needs Microsoft Entra ID P2; eligible assignments there aren't shown.");
        var noRead = r.Subscriptions.Where(s => !s.AssignmentsRead).Select(s => s.Name).ToList();
        if (noRead.Count > 0) parts.Add($"Role assignments couldn't be read in {string.Join(", ", noRead)}.");
        if (entra is null) AddEntra(r, parts);
        return string.Join(" ", parts);
    }

    private static void AddEntra(AccessReport r, List<string> parts)
    {
        // Entra: a missing directory role, permission or licence, said once each.
        if (r.Entra is { } e)
        {
            if (!e.RolesRead) parts.Add($"Entra roles couldn't be read: your sign-in needs {EntraDiscovery.RolesPermission} (or a directory reader role such as Directory Readers or Global Reader).");
            if (e.RolesRead && !e.PimRead) parts.Add(e.PimNote is { } n && n.Contains("P2")
                ? "PIM for Entra roles needs Entra ID P2, so eligible Entra roles aren't shown."
                : $"PIM for Entra roles couldn't be read, so eligible Entra roles aren't shown and people who are only eligible aren't in the least-privilege review: your sign-in needs {EntraDiscovery.PimPermission} (or Global Reader).");
            if (e.RolesRead && e.AuditRead == false) parts.Add(e.AuditNote is { } au && au.Contains("P1")
                ? "The directory audit log needs Entra ID P1, so there is no least-privilege review."
                : $"The directory audit log couldn't be read, so there is no least-privilege review: your sign-in needs {EntraDiscovery.AuditPermission} (or Reports Reader, Security Reader or Global Reader).");
            if (!e.RegistrationRead && e.RegistrationNote is { } rn) parts.Add(rn.Contains("P1")
                ? "The authentication methods registration report needs Entra ID P1, so who has registered MFA isn't shown."
                : $"Who has registered MFA couldn't be read: your sign-in needs {EntraDiscovery.RegistrationPermission} (or Reports Reader, Security Reader or Global Reader).");
            if (!e.ConditionalAccessRead) parts.Add(e.ConditionalAccessNote is { } c && c.Contains("P1")
                ? "Conditional Access needs Entra ID P1."
                : $"Conditional Access couldn't be read: your sign-in needs {EntraDiscovery.PoliciesPermission} (or Global Reader or Security Reader).");
            if (parts.Count > 0 && e.Notes().Any()) parts.Add("Notes below say why.");
        }
    }

    private sealed record Built(List<AccessItemRow> Findings, List<AccessItemRow> Assignments, List<AccessItemRow> Entra, List<AccessItemRow> Policies,
        List<AccessItemRow> LeastPrivilege, List<AccessItemRow> Pim, List<AccessItemRow> CaGaps, List<AccessItemRow> AuthMethods,
        AccessScopes? Scopes, Dictionary<string, AccessRow> RowsById);

    /// <summary>"412 of 450 members can do MFA … Methods on: Passkeys (FIDO2), Microsoft Authenticator, SMS."</summary>
    public static string AuthMethodsText(EntraReport e)
    {
        var on = e.AuthMethods.Where(m => m.Enabled).Select(m => m.TargetText == "All users" ? m.DisplayName : $"{m.DisplayName} ({m.TargetText})").ToList();
        var listed = e.RegistrationRead && e.RegistrationTotals is { } t && t.Users > e.Registrations.Count
            ? $" Listed: admins and members without MFA ({e.Registrations.Count:N0}); the other {t.Users - e.Registrations.Count:N0} users are only counted."
            : "";
        return EntraAnalyzer.AuthSummary(e) + (e.AuthMethodsPolicyRead ? $". Methods on: {(on.Count == 0 ? "none" : string.Join(", ", on))}." : ".") + listed;
    }

    /// <param name="workspace">The audit log source is a Log Analytics workspace: rows not read yet show its window.</param>
    private static Built Build(AccessReport r, bool workspace = false)
    {
        var lpRows = EntraLeastPrivilege.Review(r, includeUnread: true);
        var graphDays = r.Entra is { } au ? (au.AuditLooksShort() ? 7 : au.AuditDays > 0 ? au.AuditDays : EntraDiscovery.DefaultAuditDays) : EntraDiscovery.DefaultAuditDays;
        // Each row's window and source are its own: 90 days (or the workspace's retention) from Log Analytics, the
        // directory log's window from Microsoft Graph. A row not read yet shows the window of the source that's chosen.
        int DaysOf(LeastPrivilegeRow x) => x.Read && r.Entra is { } e ? e.DaysFor(x.Activity) : workspace ? AuditLookup.WorkspaceDays : graphDays;
        string SourceOf(LeastPrivilegeRow x) => !x.Read ? "" : x.Activity.FromGraph ? " (Graph)" : " (Log Analytics)";
        AccessItemRow FromLp(LeastPrivilegeRow x, string title, string why, string code, string risk, int rank) => new(
            risk, rank, title, x.Principal, x.PrincipalKind, x.HeldRoles, x.Standing ? "Standing" : "PIM", "Entra ID",
            !x.Read ? "Not read yet" : x.NeededRoles.Length > 0 ? x.NeededRoles : "None suggested", !x.Read ? "Not read yet" : x.NeededRoles.Length > 0 ? x.NeededRoles : "None suggested", x.ActivityText,
            !x.Read ? "Not read yet" : $"{x.Activity.Changes}{(x.Activity.Truncated ? "+" : "")} change{(x.Activity.Changes == 1 ? "" : "s")} in {DaysOf(x)} days{SourceOf(x)}", "", why, code, EntraRows.RolesUrl, "",
            RoleLabel: "Roles held", ScopeLabel: "Would need", InheritanceLabel: $"What they changed ({DaysOf(x)} days{SourceOf(x)})", StateLabel: "Changes", PortalText: "Show in the Entra admin center",
            PrincipalId: x.PrincipalId, AuditPending: !x.Read,
            Evidence: x.Read && r.Entra is { } ev ? EntraLeastPrivilege.EvidenceText(ev, x.Activity, "\n") : "",
            EvidenceLines: x.Read && r.Entra is { } el ? EntraLeastPrivilege.EvidenceLines(el, x.Activity) : null,
            RolePermissions: r.Entra is { } rp ? EntraRolePermissions.ForPerson(rp, x.HeldRoleIds, x.Read ? x.NeededRoleIds : []) : null);
        var lpById = lpRows.ToDictionary(x => $"entra-lp/{x.PrincipalId}", StringComparer.OrdinalIgnoreCase);
        var entraRows = EntraRows.Build(r);
        var caRows = EntraRows.Policies(r);
        AccessItemRow FromEntra(EntraRow x, string title, string why, string code, string risk, int rank) => new(
            risk, rank, title, x.Principal, x.PrincipalKind, x.Role, x.Privileged ? "Privileged Entra role" : "Entra role", "Entra ID", x.Scope, x.Scope,
            x.Activation.Length > 0 ? x.Activation : "No PIM settings read", x.State, "", why, code, x.PortalUrl, "",
            InheritanceLabel: "Activation (PIM settings)", StateLabel: "State", PortalText: "Show in the Entra admin center",
            Members: MembersFor(r, x.Assignment.PrincipalId, x.PrincipalKind), MembersHeader: MembersHeaderFor(r, x.Assignment.PrincipalId, x.PrincipalKind));
        AccessItemRow FromPolicy(CaRow x, string title, string why, string code, string risk, int rank) => new(
            risk, rank, title, x.Users, "", x.Grant, "", "Conditional Access", x.Apps, x.Apps, x.Conditions, x.State, "", why, code, x.PortalUrl, "",
            PrincipalLabel: "Users", RoleLabel: "Grant", ScopeLabel: "Apps", InheritanceLabel: "Conditions", StateLabel: "State", PortalText: "Show in the Entra admin center");
        var entraById = entraRows.ToDictionary(x => x.Assignment.Id, StringComparer.OrdinalIgnoreCase);
        var caById = caRows.ToDictionary(x => x.Policy.Id, StringComparer.OrdinalIgnoreCase);

        var assignmentRows = AccessRows.Build(r);
        AccessItemRow FromAssignment(AccessRow x, string title, string why, string code, string risk, int rank) => new(
            risk, rank, title, x.Principal, x.PrincipalKind, x.Role, x.RoleKind, x.Level, x.ScopeName, AccessRows.ScopeChain(x.Assignment, r),
            x.Inheritance, x.State, x.Subscriptions, why, code, x.PortalUrl, string.Join(",", x.Assignment.SubscriptionIds),
            Members: MembersFor(r, x.Assignment.PrincipalId, x.PrincipalKind), MembersHeader: MembersHeaderFor(r, x.Assignment.PrincipalId, x.PrincipalKind));

        var byId = assignmentRows.ToDictionary(x => x.Assignment.Id, StringComparer.OrdinalIgnoreCase);
        var findings = r.Findings.Select(f => byId.TryGetValue(f.ResourceId, out var x)
            ? FromAssignment(x, f.Title, f.Detail, f.Code, f.Severity.ToString(), (int)f.Severity)
            : entraById.TryGetValue(f.ResourceId, out var ex) ? FromEntra(ex, f.Title, f.Detail, f.Code, f.Severity.ToString(), (int)f.Severity)
            : lpById.TryGetValue(f.ResourceId, out var lx) ? FromLp(lx, f.Title, f.Detail, f.Code, f.Severity.ToString(), (int)f.Severity)
            : caById.TryGetValue(f.ResourceId, out var cx) ? FromPolicy(cx, f.Title, f.Detail, f.Code, f.Severity.ToString(), (int)f.Severity)
            : IsTenantWide(f) ? new AccessItemRow(f.Severity.ToString(), (int)f.Severity, f.Title, "", "", "", "", "Entra ID", "Tenant", "Tenant-wide setting", "", "", "", f.Detail, f.Code,
                f.Code.StartsWith("CA-", StringComparison.Ordinal) ? EntraRows.PoliciesUrl : f.Code.StartsWith("AUTH-", StringComparison.Ordinal) ? EntraRows.AuthMethodsUrl : EntraRows.RolesUrl, "", PortalText: "Show in the Entra admin center")
            : new AccessItemRow(f.Severity.ToString(), (int)f.Severity, f.Title, "", "", "", "", "", f.SubscriptionId is null ? "" : r.SubscriptionName(f.SubscriptionId),
                f.ResourceId, "", "", f.SubscriptionId is null ? "" : r.SubscriptionName(f.SubscriptionId), f.Detail, f.Code,
                f.ResourceId.StartsWith("/subscriptions/", StringComparison.OrdinalIgnoreCase) && !f.ResourceId.Contains("/roleDefinitions/", StringComparison.OrdinalIgnoreCase) ? AccessRows.PortalUrl(f.ResourceId) : null,
                f.SubscriptionId ?? "")).ToList();
        var all = assignmentRows.Select(x => FromAssignment(x, $"{x.Principal}: {x.Role}", x.Why.Length > 0 ? x.Why : "Not flagged.", "", x.RiskText, x.RiskRank)).ToList();
        var entra = entraRows.Select(x => FromEntra(x, $"{x.Principal}: {x.Role}", x.Why.Length > 0 ? x.Why : "Not flagged.", "", x.RiskText, x.RiskRank)).ToList();
        var policies = caRows.Select(x => FromPolicy(x, x.Policy.DisplayName, x.Why.Length > 0 ? x.Why : "Not flagged.", "", x.RiskText, x.RiskRank)).ToList();
        var lp = lpRows.Select(x => FromLp(x, x.Principal, x.Suggestion, x.Code ?? "", x.RiskText, x.RiskRank)).ToList();
        // PIM: every eligible assignment, Azure RBAC and Entra, with the role's activation settings where they were read.
        var pim = assignmentRows.Where(x => x.Assignment.State == AssignmentState.Eligible)
                .Select(x => FromAssignment(x, $"{x.Principal}: {x.Role}", x.Why.Length > 0 ? x.Why : "Not flagged.", "", x.RiskText, x.RiskRank))
            .Concat(entraRows.Where(x => x.Assignment.State == AssignmentState.Eligible)
                .Select(x => FromEntra(x, $"{x.Principal}: {x.Role}", x.Why.Length > 0 ? x.Why : "Not flagged.", "", x.RiskText, x.RiskRank)))
            .OrderByDescending(x => x.RiskRank).ThenBy(x => x.Principal, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Role, StringComparer.OrdinalIgnoreCase).ToList();
        var gaps = r.Entra is { ConditionalAccessRead: true } ce
            ? EntraAnalyzer.CaCoverage(ce).Select(g =>
            {
                var risk = g.Status == CaGapStatus.Covered ? "" : g.Status == CaGapStatus.ReportOnly ? "Low" : g.Severity.ToString();
                var rank = g.Status == CaGapStatus.Covered ? -1 : g.Status == CaGapStatus.ReportOnly ? (int)Severity.Low : (int)g.Severity;
                return new AccessItemRow(risk, rank, g.Scenario, g.PoliciesText, "", g.StatusText, "", "Conditional Access", "Tenant", "Tenant-wide", g.PoliciesText, g.StatusText, "",
                    g.Status == CaGapStatus.Covered ? $"Covered. {g.Why}" : g.Why, g.Code ?? "", EntraRows.PoliciesUrl, "",
                    PrincipalLabel: "Policies", RoleLabel: "Status", InheritanceLabel: "Policies that cover it", StateLabel: "Status", PortalText: "Show in the Entra admin center");
            }).ToList()
            : [];
        var auth = EntraRows.Registrations(r).Select(x => new AccessItemRow(
            x.RiskText, x.Risk is { } s ? (int)s : -1, x.UserText, x.UserText, x.TypeText, x.Roles.Length > 0 ? x.Roles : "None", x.Roles.Length > 0 ? "Privileged Entra role" : "",
            "Entra ID", x.User.MethodsText, x.User.MethodsText, $"MFA: {x.MfaText} · Phishing-resistant: {x.PhishingResistantText} · Passwordless: {x.PasswordlessText}",
            x.MfaText, "", x.Why.Length > 0 ? x.Why : "Not flagged.", "", EntraRows.RegistrationUrl, "",
            PrincipalLabel: "User", RoleLabel: "Privileged roles", ScopeLabel: "Methods registered", InheritanceLabel: "Strength", StateLabel: "Can do MFA",
            PortalText: "Show in the Entra admin center", PrincipalId: x.User.Id)).ToList();
        // The By resource tree, when Azure RBAC was read.
        var scopes = r.RbacScannedAt is not null || r.Subscriptions.Count > 0 ? new AccessScopes(r) : null;
        return new Built(findings, all, entra, policies, lp, pim, gaps, auth, scopes, byId);
    }

    private static bool IsTenantWide(Finding f) => IsEntraCode(f.Code);

    /// <summary>A group's member list for the detail panel; null for anything that isn't a group.</summary>
    internal static IReadOnlyList<GroupMemberLine>? MembersFor(AccessReport r, string principalId, string kind) =>
        kind.StartsWith("Group", StringComparison.Ordinal) ? GroupMemberLines.For(r, principalId) : null;

    internal static string MembersHeaderFor(AccessReport r, string principalId, string kind) =>
        kind.StartsWith("Group", StringComparison.Ordinal) ? GroupMemberLines.Header(r, principalId) : "";

    /// <summary>Entra findings (roles, PIM for Entra roles, Conditional Access, least privilege) go on the Entra page; the rest on Resource access.</summary>
    private static bool IsEntraCode(string code) => AccessAnalyzer.IsEntraCode(code);

    private void ApplyFilter()
    {
        var keep = Selected;
        Rows.Clear();
        var subs = SubscriptionPicker.SelectedIds;
        var q = Search.Trim();
        var list = View switch { AccessView.ByResource => _effective, AccessView.Assignments => _assignments, AccessView.EntraRoles => _entra, AccessView.ConditionalAccess => _policies, AccessView.LeastPrivilege => _leastPrivilege, AccessView.Pim => _pim, AccessView.CaGaps => _caGaps, AccessView.AuthMethods => _authMethods, _ => _findings };
        foreach (var r in list)
        {
            if (View == AccessView.Findings && IsEntraCode(r.Code) != EntraPage) continue;   // each page lists its own findings
            if (View == AccessView.Pim && IsEntraRow(r) != EntraPage) continue;              // and its own PIM-eligible assignments
            // Entra and Conditional Access rows are tenant-wide, so they apply to every subscription.
            if (!EntraPage && View != AccessView.ByResource && subs is not null && r.SubscriptionIds.Length > 0 && !r.SubscriptionIds.Split(',').Any(subs.Contains)) continue;
            if (q.Length > 0 && !$"{r.Title} {r.Principal} {r.Role} {r.ScopeName} {r.State} {r.PrincipalKind} {r.Inheritance}".Contains(q, StringComparison.OrdinalIgnoreCase)) continue;
            Rows.Add(r);
        }
        // A rebuilt row (their audit log just came in) is a new object: keep the selection on the same person.
        Selected = keep is not null && Rows.Contains(keep) ? keep
            : keep is { PrincipalId.Length: > 0 } && Rows.FirstOrDefault(r => r.PrincipalId.Equals(keep.PrincipalId, StringComparison.OrdinalIgnoreCase)) is { } same ? same
            : Rows.FirstOrDefault();
        EmptyText = Rows.Count > 0 ? ""
            : !HasAccess ? Headline
            : q.Length > 0 || (!EntraPage && subs is not null && View != AccessView.ByResource) ? "Nothing matches the filter."
            : View switch
            {
                AccessView.Findings when EntraPage => HasEntra ? "No Entra findings. Open Entra roles or Conditional Access to see everything that was read." : NoEntra,
                AccessView.Findings => "No risky assignments found. Switch to All assignments to see every role.",
                AccessView.ByResource => _scopes is null ? NoResources : SelectedScope is null ? "Select a scope to see who has access there." : "No role assignment applies here that this scan could read.",
                AccessView.EntraRoles => "No Entra role assignments were read.",
                AccessView.ConditionalAccess => "No Conditional Access policies were read.",
                AccessView.LeastPrivilege => "Nobody holds a privileged Entra role that the audit log could be read for.",
                AccessView.CaGaps => "Conditional Access wasn't read.",
                AccessView.AuthMethods => "No users were read from the registration report.",
                AccessView.Pim => EntraPage ? "No PIM-eligible Entra role assignments were read." : "No PIM-eligible Azure role assignments were read.",
                _ => "No role assignments were read.",
            };
        OnPropertyChanged(nameof(CanReadAll));
    }

    /// <summary>Plain text of the visible rows, for pasting into a ticket.</summary>
    public string AsText()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine(Headline);
        foreach (var r in Rows)
            sb.AppendLine(View switch
            {
                AccessView.Findings => $"[{r.Risk}] {r.Title}. {r.Why}",
                AccessView.ConditionalAccess => $"{(r.HasRisk ? $"[{r.Risk}] " : "")}{r.Title} ({r.State}) · users: {r.Principal} · apps: {r.ScopeName} · {r.Inheritance} · grant: {r.Role}",
                AccessView.LeastPrivilege => $"{(r.HasRisk ? $"[{r.Risk}] " : "")}{r.Principal} · holds {r.Role} · {r.State}: {r.Inheritance} · {r.Why}{(r.HasEvidence ? $" Why: {r.Evidence.Replace("\n", "; ")}" : "")}",
                AccessView.CaGaps => $"{r.Title}: {r.State} · policies: {r.Principal} · {r.Why}",
                AccessView.AuthMethods => $"{(r.HasRisk ? $"[{r.Risk}] " : "")}{r.Principal} ({r.PrincipalKind}) · roles: {r.Role} · {r.Inheritance} · methods: {r.ScopeName}",
                AccessView.EntraRoles or AccessView.Pim => $"{(r.HasRisk ? $"[{r.Risk}] " : "")}{r.Principal} ({r.PrincipalKind}) · {r.Role} · {r.ScopeName} · {r.State} · {r.Inheritance}",
                _ => $"{(r.HasRisk ? $"[{r.Risk}] " : "")}{r.Principal} ({r.PrincipalKind}) · {r.Role} ({r.RoleKind}) · {r.Level} {r.ScopeName} · {r.Inheritance} · {r.State}",
            });
        return sb.ToString();
    }

    public string? AssignmentsCsv() => main.Identity?.Access is { } a ? AccessCsv.Assignments(a) : null;

    /// <summary>The CSV for the view on screen, and its file name.</summary>
    public (string Name, string Csv)? ViewCsv(AccessView view) => main.Identity?.Access is not { } a ? null : view switch
    {
        AccessView.ByResource => ScopeCsv(_csvScope),
        AccessView.Findings => EntraPage ? ("entra-findings.csv", AccessCsv.Findings(a, entra: true)) : ("resource-access-findings.csv", AccessCsv.Findings(a, entra: false)),
        AccessView.EntraRoles => ("access-entra-roles.csv", EntraCsv.Roles(a)),
        AccessView.ConditionalAccess => ("access-conditional-access.csv", EntraCsv.Policies(a)),
        AccessView.LeastPrivilege => ("access-least-privilege.csv", EntraCsv.LeastPrivilege(a)),
        AccessView.CaGaps => ("access-conditional-access-gaps.csv", EntraCsv.CaGaps(a)),
        AccessView.AuthMethods => ("access-auth-methods-users.csv", EntraCsv.Registrations(a)),
        AccessView.Pim => EntraPage ? ("entra-pim-eligible.csv", EntraCsv.Pim(a, entra: true)) : ("resource-pim-eligible.csv", EntraCsv.Pim(a, entra: false)),
        _ => ("access-assignments.csv", AccessCsv.Assignments(a)),
    };
    public string? FindingsCsv() => main.Identity?.Access is { } a ? AccessCsv.Findings(a) : null;
    public string? ReportHtml() => main.Identity?.Access is { } a ? AccessHtml.Render(a) : null;

    /// <summary>The detail panel's table of what the selected person changed.</summary>
    private void ShowActivities(AccessItemRow? row)
    {
        SelectedActivities.Clear();
        if (row is not { PrincipalId.Length: > 0 } || main.Identity?.Access?.Entra is not { } e) return;
        if (e.Activity.LastOrDefault(a => a.PrincipalId.Equals(row.PrincipalId, StringComparison.OrdinalIgnoreCase)) is { } activity) Fill(activity, e);
    }

    /// <summary>
    /// Least privilege on demand: once a person has stayed selected for a moment, read their audit log off the UI thread,
    /// from Microsoft Graph (every page of the window, filling in as pages arrive) or the chosen workspace, then rebuild
    /// the rows. A newer selection cancels an older read; Stop keeps what was read.
    /// </summary>
    private async void LookUpSelected(AccessItemRow? row)
    {
        _lookup?.Cancel();
        _lookup = null;
        _stopRequested = false;
        IsLoadingActivity = false;
        ActivityStatus = ReadNote(row);
        if (IsReadingAll) return;   // Read all is reading everyone, this person included
        if (View != AccessView.LeastPrivilege || row is not { PrincipalId.Length: > 0 } || main.Identity is not { Access: { } access } snap) return;
        var source = UseWorkspace ? AuditSource.Workspace : AuditSource.Graph;
        if (!AuditLookup.Needed(access, row.PrincipalId, source)) return;
        if (snap.Meta.IsSample) { ActivityStatus = "The sample has no live directory to read an audit log from."; return; }
        var workspace = SelectedWorkspace;
        if (source == AuditSource.Workspace && workspace is null) { ActivityStatus = Workspaces.Count > 0 ? "Choose a workspace to read their audit log from." : ""; return; }
        var cts = _lookup = new CancellationTokenSource();
        try
        {
            await Task.Delay(LookupDelay, cts.Token);
            IsLoadingActivity = true;
            ActivityStatus = source == AuditSource.Workspace
                ? $"Querying {workspace!.Name} for what {row.Principal} changed in the last {AuditLookup.WorkspaceDays} days…"
                : $"Reading what {row.Principal} changed from the directory audit log…";
            var progress = new Progress<PrincipalActivity>(a =>
            {
                if (!ReferenceEquals(_lookup, cts) || !ReferenceEquals(Selected, row)) return;
                ActivityStatus = $"Read {a.Entries:N0} entries so far…";
                Fill(a, access.Entra!);
            });
            var why = await Task.Run(async () =>
            {
                if (source == AuditSource.Workspace)
                {
                    using var la = main.CreateLogAnalyticsClient();
                    return await AuditLookup.ReadAsync(la, workspace!, access, row.PrincipalId, DateTimeOffset.UtcNow, cts.Token);
                }
                using var graph = main.CreateGraphClient();
                return await AuditLookup.ReadAsync(graph, access, row.PrincipalId, DateTimeOffset.UtcNow,
                    new AuditReadOptions { Progress = progress, Stop = () => _stopRequested }, cts.Token);
            }, cts.Token);
            if (cts.IsCancellationRequested || !ReferenceEquals(main.Identity?.Access, access)) return;
            _lastLookupNote = (row.PrincipalId, why);
            Refresh(force: true);
            if (ReferenceEquals(Selected, row)) ActivityStatus = why ?? ReadNote(row);   // not rebuilt: it couldn't be read
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (!cts.IsCancellationRequested) ActivityStatus = $"Their audit log couldn't be read: {AzScope.Core.Auth.DelegatedCredential.CleanMessage(ex.Message)}";
        }
        finally
        {
            if (ReferenceEquals(_lookup, cts)) { IsLoadingActivity = false; _lookup = null; }
            cts.Dispose();
        }
    }

    private volatile bool _stopRequested;
    private (string Id, string? Why) _lastLookupNote;

    /// <summary>Stop reading: what was read so far is kept, marked as a lower bound. A workspace query is one request, so it's cancelled.</summary>
    public void StopActivity()
    {
        if (!IsLoadingActivity) return;
        if (UseWorkspace) _lookup?.Cancel();
        else _stopRequested = true;
    }

    /// <summary>Where the selected person's log came from, how far back, and why it stopped early if it did.</summary>
    private string ReadNote(AccessItemRow? row)
    {
        if (row is not { PrincipalId.Length: > 0 } || main.Identity?.Access?.Entra is not { } e) return "";
        var a = e.Activity.LastOrDefault(x => x.PrincipalId.Equals(row.PrincipalId, StringComparison.OrdinalIgnoreCase));
        if (a is null) return "";
        var source = a.FromGraph ? PrincipalActivity.GraphSource : a.Source;
        var since = a.Since ?? e.AuditSince;
        var text = $"From {source}, {e.WindowTextFor(a)}{(since is { } d && a.FromGraph && !e.AuditLooksShort() || !a.FromGraph && since is not null ? $" (since {since!.Value.ToLocalTime():dd MMM yyyy})" : "")}: {a.Entries:N0} entries read.";
        if (a.Stopped is { } stopped) text += $" {stopped}";
        else if (_lastLookupNote.Id.Equals(row.PrincipalId, StringComparison.OrdinalIgnoreCase) && _lastLookupNote.Why is { } why) text += $" {why}";
        return text;
    }

    private void Fill(PrincipalActivity activity, EntraReport e)
    {
        SelectedActivities.Clear();
        foreach (var (a, needs) in EntraLeastPrivilege.Resolve(activity.Activities))
            SelectedActivities.Add(new ActivityLine(a.Activity, a.Count, a.Last is { } d ? d.ToLocalTime().ToString("dd MMM yyyy") : "",
                needs is { } role ? e.RoleName(role) : "Not mapped to one role"));
    }

    // ---------- audit log source ----------

    /// <summary>Read audit logs from a Log Analytics (Sentinel) workspace, 90 days, instead of Microsoft Graph, 30 days.</summary>
    [ObservableProperty] private bool _useWorkspace;
    [ObservableProperty] private LogAnalyticsWorkspace? _selectedWorkspace;
    [ObservableProperty] private string _workspaceStatus = "";
    public ObservableCollection<LogAnalyticsWorkspace> Workspaces { get; } = [];
    public bool UseGraph { get => !UseWorkspace; set { if (value) UseWorkspace = false; } }

    partial void OnUseWorkspaceChanged(bool value)
    {
        OnPropertyChanged(nameof(CanReadAll));
        OnPropertyChanged(nameof(UseGraph));
        Refresh(force: true);   // rows not read yet, and the caveat, show the chosen source's window
        if (value && Workspaces.Count == 0) LoadWorkspaces();
        else LookUpSelected(Selected);
    }

    partial void OnSelectedWorkspaceChanged(LogAnalyticsWorkspace? value)
    {
        OnPropertyChanged(nameof(CanReadAll));
        // Once one is chosen, drop "Choose…" but keep any note about subscriptions that refused.
        if (value is not null && _workspaceListing is { } listing) WorkspaceStatus = LogAnalyticsWorkspaces.StatusText(listing, true, main.Identity?.Meta.Scope.SingleSubscriptionId is not null);
        if (UseWorkspace) LookUpSelected(Selected);
    }

    private WorkspaceListing? _workspaceListing;
    private string _workspaceTenant = "";

    /// <summary>The workspace list is being searched for: the picker shows progress instead of an empty list.</summary>
    [ObservableProperty] private bool _isLoadingWorkspaces;

    /// <summary>Search again (a workspace made or a role activated since); otherwise the session's list is reused.</summary>
    public void RefreshWorkspaces() => LoadWorkspaces(refresh: true);

    private async void LoadWorkspaces(bool refresh = false)
    {
        if (IsLoadingWorkspaces) return;
        IsLoadingWorkspaces = true;
        WorkspaceStatus = "Finding Log Analytics workspaces…";
        try
        {
            var progress = new Progress<string>(m => { if (IsLoadingWorkspaces) WorkspaceStatus = m; });
            var listing = await main.ListWorkspacesAsync(CancellationToken.None, progress, refresh);
            _workspaceListing = listing;
            var keep = SelectedWorkspace?.Id;
            Workspaces.Clear();
            foreach (var w in listing.Workspaces) Workspaces.Add(w);
            // One Sentinel workspace (or one workspace) is used straight away; with several, you choose.
            SelectedWorkspace = Workspaces.FirstOrDefault(w => w.Id.Equals(keep, StringComparison.OrdinalIgnoreCase)) ?? LogAnalyticsWorkspaces.Obvious(listing.Workspaces);
            IsLoadingWorkspaces = false;
            WorkspaceStatus = LogAnalyticsWorkspaces.StatusText(listing, SelectedWorkspace is not null, main.Identity?.Meta.Scope.SingleSubscriptionId is not null);
            LookUpSelected(Selected);
        }
        catch (Exception ex) { WorkspaceStatus = $"Workspaces couldn't be listed: {AzScope.Core.Auth.DelegatedCredential.CleanMessage(ex.Message)}"; }
        finally { IsLoadingWorkspaces = false; }
    }
}
