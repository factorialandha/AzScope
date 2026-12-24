using System.Collections.ObjectModel;
using System.IO;
using AzScope.Core.Analysis;
using AzScope.Core.Auth;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Layout;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AzScope.App.ViewModels;

/// <summary>All the read-only views over one snapshot. The UI never talks to Azure directly.</summary>
public sealed partial class MainViewModel : ObservableObject
{
    private NetworkIndex? _index;

    [ObservableProperty] private Snapshot? _snapshot;
    /// <summary>
    /// The open identity snapshot (RBAC, Entra, PIM, Conditional Access), kept apart from the network <see cref="Snapshot"/>:
    /// scanned, opened, imported and saved on its own. Null when none is open.
    /// </summary>
    [ObservableProperty] private IdentitySnapshot? _identity;
    [ObservableProperty] private bool _hasIdentity;
    [ObservableProperty] private Diagram? _diagram;
    [ObservableProperty] private string _scopeText = "No snapshot loaded";
    [ObservableProperty] private string _signedInText = "Not signed in";
    [ObservableProperty] private string _snapshotText = "";
    [ObservableProperty] private string _coverageText = "";
    [ObservableProperty] private string _statusText = "Scan a subscription, or open a saved snapshot or the sample estate.";
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private bool _hasSnapshot;
    /// <summary>The setting "Encrypt saved snapshots" (off by default, Windows DPAPI for the current user).</summary>
    [ObservableProperty] private bool _encryptSnapshots = AzScope.App.Services.Settings.Load().EncryptSnapshots;
    /// <summary>True when the open snapshot was read from an encrypted file; shown as a lock badge.</summary>
    [ObservableProperty] private bool _snapshotEncrypted;
    public bool CanEncryptSnapshots => SnapshotProtection.IsSupported;

    // Diagram
    [ObservableProperty] private bool _showInternet = true;
    [ObservableProperty] private bool _showOnPrem = true;
    [ObservableProperty] private bool _showEastWest = true;
    [ObservableProperty] private bool _showPeering = true;
    [ObservableProperty] private bool _showInbound = true;
    /// <summary>Draw each DNAT rule as its own line from its origin to the firewall, instead of one grouped line with the rules on hover.</summary>
    [ObservableProperty] private bool _splitDnatRules;
    [ObservableProperty] private double _zoom = 1.0;
    [ObservableProperty] private string _diagramSummary = "";
    /// <summary>Why the diagram is in hub and spoke or columns, shown under the Layout dropdown's tooltip and in the status line.</summary>
    [ObservableProperty] private string _arrangementReason = "";
    /// <summary>Subscriptions the diagram shows. Tick several to draw just those; none ticked draws every one.</summary>
    public SubscriptionPicker SubscriptionPicker { get; } = new();

    public MainViewModel() => SubscriptionPicker.Changed += RebuildDiagram;
    public event Action? DiagramChanged;

    // Selected subnet and its path trace
    public ObservableCollection<SubnetItem> Subnets { get; } = [];
    [ObservableProperty] private SubnetItem? _selectedSubnet;
    [ObservableProperty] private string _traceTitle = "";
    [ObservableProperty] private string _traceSubtitle = "";
    [ObservableProperty] private string _internetSummary = "";
    [ObservableProperty] private string _internetClass = "";
    [ObservableProperty] private string _onPremSummary = "";
    [ObservableProperty] private string _traceNsg = "";
    [ObservableProperty] private string _traceRoute = "";
    [ObservableProperty] private string _traceVerified = "";
    [ObservableProperty] private bool _traceBypass;
    [ObservableProperty] private bool _tracePartlyOutside;
    public ObservableCollection<PathStep> InternetSteps { get; } = [];
    public ObservableCollection<PathStep> OnPremSteps { get; } = [];
    public ObservableCollection<string> EastWestLines { get; } = [];

    // Egress
    public ObservableCollection<EgressRow> EgressRows { get; } = [];
    /// <summary>Subnets whose internet traffic leaves without passing the firewall, for the Exposure summary.</summary>
    [ObservableProperty] private int _bypassCount;
    [ObservableProperty] private string _egressFilter = "";
    [ObservableProperty] private bool _egressOnlyIssues;
    [ObservableProperty] private string _egressHeadline = "";

    // Routes
    public ObservableCollection<RouteRow> RouteRows { get; } = [];
    [ObservableProperty] private string _routeProbe = "";
    [ObservableProperty] private string _routeProbeResult = "";
    [ObservableProperty] private string _routesHeader = "";

    // Firewall
    public ObservableCollection<OptionItem> Firewalls { get; } = [];
    [ObservableProperty] private OptionItem? _selectedFirewall;
    public ObservableCollection<FirewallRuleRow> FirewallRuleRows { get; } = [];
    /// <summary>Traffic into Azure that firewall rules allow: DNAT, and network and application rules from outside the scanned VNets.</summary>
    public ObservableCollection<InboundFlowRow> InboundFlowRows { get; } = [];
    [ObservableProperty] private string _inboundHeadline = "Open a snapshot to see the inbound traffic its firewall rules allow.";
    [ObservableProperty] private string _inboundSearch = "";
    [ObservableProperty] private bool _inboundOnlyInternet;
    /// <summary>Shown in place of the grid when it has no rows: why, and what to do.</summary>
    [ObservableProperty] private string _inboundEmptyText = "Open a snapshot to see the inbound traffic its firewall rules allow.";
    public ObservableCollection<string> InboundNotes { get; } = [];
    private List<InboundFlowRow> _inboundAll = [];
    [ObservableProperty] private string _firewallSearch = "";
    [ObservableProperty] private string _flowSource = "";
    [ObservableProperty] private string _flowDestination = "";
    [ObservableProperty] private string _flowPort = "";
    [ObservableProperty] private string _flowResult = "";
    [ObservableProperty] private string _firewallHeader = "";

    // NSG
    public ObservableCollection<OptionItem> Nsgs { get; } = [];
    [ObservableProperty] private OptionItem? _selectedNsg;
    public ObservableCollection<NsgRuleRow> NsgRows { get; } = [];
    [ObservableProperty] private string _nsgHeader = "";

    // Hybrid, findings, scope
    public ObservableCollection<HybridRow> HybridRows { get; } = [];
    public ObservableCollection<FindingRow> FindingRows { get; } = [];
    public ObservableCollection<ExternalRow> ExternalRows { get; } = [];
    public ObservableCollection<string> Warnings { get; } = [];
    [ObservableProperty] private string _findingsHeadline = "";

    // DNS
    public ObservableCollection<DnsVnetRow> DnsVnetRows { get; } = [];
    public ObservableCollection<DnsZoneRow> DnsZoneRows { get; } = [];
    public ObservableCollection<DnsForwardRow> DnsForwardRows { get; } = [];

    // Changes against another snapshot
    private SnapshotComparison? _comparison;
    public ObservableCollection<ChangeRow> ChangeRows { get; } = [];
    [ObservableProperty] private bool _hasComparison;
    [ObservableProperty] private string _changesHeadline = "Open a snapshot, then compare it with an earlier one to see what changed.";
    [ObservableProperty] private string _changesNotes = "";
    [ObservableProperty] private string _changesFilter = "";
    [ObservableProperty] private bool _changesOnlyReview;

    // ---------- F1 reachability ----------

    /// <summary>Checks one flow against the open snapshot, hop by hop. Reads the snapshot only; never calls Azure.</summary>
    public ReachResult? CheckReachability(ReachQuery query) =>
        _index is null ? null : new ReachabilityChecker(_index).Check(query);

    /// <summary>
    /// G16: asks Network Watcher about the flow from a running VM in the source subnet (next hop and IP flow verify).
    /// The only Reachability action that calls Azure; read-only diagnostics, run only when the user asks.
    /// </summary>
    public async Task<string> ConfirmWithNetworkWatcherAsync(ReachQuery query, CancellationToken ct)
    {
        if (_index is null) return "Open or scan a snapshot first.";
        if (Snapshot?.Meta.Redacted == true) return "This is a redacted copy: its names and addresses aren't real, so Azure can't be asked about them.";
        var (nic, source, sourceNote) = NetworkWatcherCheck.PickSource(_index.NicsIn(query.SourceSubnetId), query.SourceIp);
        if (nic is null) return "Network Watcher needs a VM in the source subnet, and the snapshot has none there.";
        if (!query.ToInternet && System.Net.IPAddress.TryParse(query.Destination.Trim(), out var dest) && dest.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            return "Network Watcher's next hop and IP flow verify check IPv4 only, so this IPv6 destination can't be asked.";
        var auth = _lastAuth ?? await Task.Run(() =>
        {
            var settings = AzScope.App.Services.Settings.Load();
            return new AuthOptions { Mode = settings.AuthMode, TenantId = settings.TenantId };
        });
        auth.InteractivePrompt = m => StatusText = m;
        var credential = _credentials.Get(auth);
        var destination = query.ToInternet ? ReachabilityChecker.InternetProbe : query.Destination.Trim();
        try
        {
            var result = await Task.Run(async () =>
            {
                using var arm = new ArmClient(credential, null);
                return await new NetworkWatcherCheck(arm).RunAsync(nic, source, destination, query.Protocol, query.Port, ct);
            }, ct);
            if (sourceNote is not null) result.Notes.Insert(0, sourceNote);
            return result.Text;
        }
        catch (OperationCanceledException) { return "Network Watcher check cancelled."; }
        catch (Exception ex) { return $"Network Watcher check failed: {DelegatedCredential.CleanMessage(ex.Message)}"; }
    }

    // ---------- F2 internet exposure ----------

    /// <summary>Every inbound path from the internet in the open snapshot, riskiest first. Reads the snapshot only.</summary>
    public List<ExposureEntry> InternetExposure() =>
        _index is null ? [] : new ExposureAnalyzer(_index).Run();

    /// <summary>The same list plus the paths that look exposed but are not (<see cref="ExposureAnalyzer.Notes"/>).</summary>
    public (List<ExposureEntry> Entries, List<string> Notes) InternetExposureWithNotes()
    {
        if (_index is null) return ([], []);
        var analyzer = new ExposureAnalyzer(_index);
        var entries = analyzer.Run();
        var notes = analyzer.Notes.ToList();
        // G20: no Defender recommendations in a path's details only means "nothing open" when the scan read Defender for Cloud.
        if (entries.Count > 0 && !_index.Inventory.DefenderRead)
            notes.Insert(0, "Defender for Cloud wasn't read for this snapshot (older file, or no access), so a path with no Defender for Cloud recommendations in its details doesn't mean nothing is flagged.");
        // G15: with an identity file open too, paths to a VM or app whose managed identity holds a powerful role rank higher.
        if (Identity is { } idFile && Snapshot is { } snap && IdentityExposure.TenantMismatch(snap, idFile) is { } mismatch) notes.Insert(0, mismatch);
        else if (Identity?.Access is { } access && IdentityExposure.Annotate(entries, _index.Inventory, access) is var marked and > 0)
        {
            entries = entries.OrderByDescending(e => e.Risk).ThenByDescending(e => e.Unfiltered).ThenBy(e => e.Entry, StringComparer.OrdinalIgnoreCase).ToList();
            notes.Insert(0, $"{marked} path{(marked == 1 ? " leads" : "s lead")} to a VM or app whose managed identity holds Owner, Contributor or a role that grants access (from the open identity file), so {(marked == 1 ? "it ranks" : "they rank")} higher.");
        }
        return (entries, notes);
    }

    /// <summary>
    /// F9 Design-review pack: diagrams, every CSV and a summary in one zip, optionally redacted. Writes a local file only.
    /// </summary>
    public async Task<string?> ExportReviewPackAsync(string zipPath, bool redact)
    {
        if (Snapshot is null) return null;
        var snap = Snapshot;
        var options = new ReviewPackOptions { Redact = redact, GuardrailsOff = AzScope.App.Services.Settings.Load().GuardrailsOff };
        return await Task.Run(() => ReviewPack.WriteAsync(snap, zipPath, options));
    }

    /// <summary>F4 IP address planner for the open snapshot. Snapshot only.</summary>
    public IpPlanner? IpPlanner() => _index is null ? null : new IpPlanner(_index);

    /// <summary>F5 Orphans and waste for the open snapshot: unused resources with a rough monthly cost. Report only.</summary>
    public List<Orphan> Orphans() => _index is null ? [] : new OrphanFinder(_index).Run();

    /// <summary>F3 Guardrails for the open snapshot, with the rules the user turned off marked disabled.</summary>
    public GuardrailReport Guardrails() =>
        _index is null || Snapshot is null ? new GuardrailReport()
            : new GuardrailEvaluator(_index).Run(Snapshot.Paths, AzScope.App.Services.Settings.Load().GuardrailsOff);

    /// <summary>Turns a guardrail rule on or off and remembers it. This only hides the rule; nothing in Azure changes.</summary>
    public void SetGuardrailEnabled(string ruleId, bool enabled)
    {
        var settings = AzScope.App.Services.Settings.Load();
        settings.GuardrailsOff.RemoveAll(id => id.Equals(ruleId, StringComparison.OrdinalIgnoreCase));
        if (!enabled) settings.GuardrailsOff.Add(ruleId);
        settings.Save();
    }

    /// <summary>guardrails.csv for the open snapshot, leaving out rules that are turned off.</summary>
    public string GuardrailsCsv() =>
        Snapshot is null ? "" : Csv.Guardrails(Snapshot, AzScope.App.Services.Settings.Load().GuardrailsOff);

    /// <summary>The subnet a resource sits in, for "Show on diagram": a subnet id itself, or a NIC's subnet.</summary>
    public string? SubnetIdOf(string? resourceId)
    {
        if (_index is null || resourceId is null) return null;
        if (_index.Subnets.ContainsKey(resourceId)) return resourceId;
        return _index.Nics.TryGetValue(resourceId, out var nic) ? nic.SubnetId : _index.ScaleSets.GetValueOrDefault(resourceId)?.Nics.FirstOrDefault()?.SubnetId;
    }

    // ---------- loading ----------

    /// <summary>The index and the unfiltered diagram, built off the UI thread so a large estate doesn't freeze the window.</summary>
    private sealed record Prepared(NetworkIndex Index, Diagram Diagram);
    private Diagram? _prebuilt;

    private static Prepared Prepare(Snapshot snap) => new(new NetworkIndex(snap.Inventory), DiagramLayout.Build(snap, new LayoutOptions { FoldSpokesAbove = FoldSpokesAbove }));

    /// <summary>In the hub and spoke layout, spokes start folded when there are more than this many (exports draw them all open).</summary>
    public const int FoldSpokesAbove = 6;

    /// <summary>Diagram arrangement picked in the toolbar (index of Auto, Hub and spoke, Columns); remembered for next time.</summary>
    [ObservableProperty] private int _arrangementIndex = (int)AzScope.App.Services.Settings.Load().DiagramArrangement;

    partial void OnArrangementIndexChanged(int value)
    {
        var choice = (DiagramArrangement)value;
        _ = Task.Run(() => { var st = AzScope.App.Services.Settings.Load(); st.DiagramArrangement = choice; st.Save(); });
        StatusText = choice switch
        {
            DiagramArrangement.HubAndSpoke => "Hub and spoke: hubs in the middle, spokes on both sides.",
            DiagramArrangement.Columns => "Columns: hubs in one column, the other subscriptions stacked beside them.",
            _ => $"Auto: hub and spoke once a hub has {DiagramLayout.HubAndSpokeMinSpokes} or more spoke subscriptions, otherwise columns.",
        };
        RebuildDiagram();
    }

    /// <summary>Which lines the diagram shows: all connections, ingress, egress, or the security view of exposure points.</summary>
    [ObservableProperty] private DiagramView _diagramView;
    public bool ViewAll { get => DiagramView == DiagramView.All; set { if (value) DiagramView = DiagramView.All; } }
    public bool ViewIngress { get => DiagramView == DiagramView.Ingress; set { if (value) DiagramView = DiagramView.Ingress; } }
    public bool ViewEgress { get => DiagramView == DiagramView.Egress; set { if (value) DiagramView = DiagramView.Egress; } }
    public bool ViewSecurity { get => DiagramView == DiagramView.Security; set { if (value) DiagramView = DiagramView.Security; } }

    partial void OnDiagramViewChanged(DiagramView value)
    {
        foreach (var n in new[] { nameof(ViewAll), nameof(ViewIngress), nameof(ViewEgress), nameof(ViewSecurity) }) OnPropertyChanged(n);
        StatusText = value switch
        {
            DiagramView.Ingress => "Ingress: DNAT rules, App Gateway frontends and resources with their own public IP.",
            DiagramView.Egress => "Egress: each subnet's way out to the internet and on-premises.",
            DiagramView.Security => "Security: exposure points stand out. Anything reachable from outside, and subnets whose egress bypasses the firewall.",
            _ => "All connections.",
        };
        RebuildDiagram();
    }

    private static Task<Prepared> PrepareAsync(Snapshot snap) => Task.Run(() => Prepare(snap));

    public void Load(Snapshot snap) => Load(snap, null);

    private void Load(Snapshot snap, Prepared? prepared)
    {
        Snapshot = snap;
        SnapshotEncrypted = false;
        _index = prepared?.Index ?? new NetworkIndex(snap.Inventory);
        _prebuilt = prepared?.Diagram;
        _expandedGroups.Clear();
        _foldOverrides.Clear();
        AllOpen = false;
        HasSnapshot = true;
        var subCount = snap.Inventory.Subscriptions.Count;
        ScopeText = snap.Meta.IsSample ? "Sample estate (not live data)" : snap.Meta.Scope.Describe();
        SignedInText = snap.Meta.ScannedBy.Length > 0 ? $"Scanned as {snap.Meta.ScannedBy} · {snap.Meta.AuthMethod}" : snap.Meta.AuthMethod;
        SnapshotText = $"Snapshot {snap.Meta.TakenAt.ToLocalTime():dd MMM yyyy, HH:mm}";
        var cov = snap.Inventory.Subscriptions.GroupBy(s => s.Coverage).OrderBy(g => g.Key).Select(g => $"{g.Count()} {CoverageName(g.Key)}");
        CoverageText = string.Join(" · ", cov);

        SubscriptionPicker.Load(snap.Inventory.Subscriptions.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .Select(s => (s.Id, s.Access switch
            {
                SubscriptionAccess.Lighthouse => $"{s.Name} (via Lighthouse)",
                SubscriptionAccess.Guest => $"{s.Name} (guest tenant)",
                _ => s.Name,
            })));

        Subnets.Clear();
        foreach (var p in snap.Paths.Where(p => !NetworkIndex.PlatformSubnets.Contains(p.SubnetName) || p.SubnetName == "AzureFirewallSubnet"))
            Subnets.Add(new SubnetItem(p.SubnetId, p.SubnetName, ResourceIds.NameOf(p.VnetId), _index.SubscriptionName(p.SubscriptionId), p.Prefix));

        BuildEgress();
        Firewalls.Clear();
        foreach (var f in snap.Inventory.Firewalls.OrderBy(f => f.Name)) Firewalls.Add(new OptionItem(f.Id, f.Name));
        SelectedFirewall = Firewalls.FirstOrDefault();
        BuildInbound();
        Nsgs.Clear();
        foreach (var n in snap.Inventory.NetworkSecurityGroups.OrderBy(n => n.Name)) Nsgs.Add(new OptionItem(n.Id, n.Name));
        // Effective rules, read per sample NIC when the opt-in role allows it: what Azure really applies.
        foreach (var nicId in snap.Inventory.EffectiveNsgs.Keys.OrderBy(ResourceIds.NameOf, StringComparer.OrdinalIgnoreCase))
            Nsgs.Add(new OptionItem(EffectivePrefix + nicId, $"Effective · {ResourceIds.NameOf(nicId)}"));
        SelectedNsg = Nsgs.FirstOrDefault();
        BuildHybrid();
        BuildFindings();
        BuildDns();
        ClearComparison();

        ExternalRows.Clear();
        foreach (var e in snap.Inventory.ExternalReferences)
            ExternalRows.Add(new ExternalRow(e.Name, e.Kind, e.Reason, ResourceIds.NameOf(e.ReferencedBy), e.Id));
        Warnings.Clear();
        foreach (var w in snap.Meta.Warnings) Warnings.Add(w);

        SelectedSubnet = Subnets.FirstOrDefault(s => snap.Paths.First(p => p.SubnetId == s.Id).PolicyCheck == "Bypass") ?? Subnets.FirstOrDefault();
        RebuildDiagram();
        StatusText = $"{snap.Inventory.VirtualNetworks.Count} VNets · {snap.Paths.Count} subnets · {snap.Findings.Count} findings" +
                     (snap.Meta.Warnings.Count > 0 ? $" · {snap.Meta.Warnings.Count} warnings" : "");
    }

    public async Task OpenSnapshotAsync(string path)
    {
        try
        {
            IsBusy = true;
            StatusText = $"Opening {Path.GetFileName(path)}";
            // Either kind of file: an identity snapshot opens in Identity, a network one in Network. An older network
            // snapshot that still carries identity data opens in both, split apart.
            var (snap, identity, encrypted) = await Task.Run(async () =>
            {
                var (s, id) = await IdentitySnapshot.LoadAnyAsync(path);
                if (s is not null && s.Paths.Count == 0) Analyzer.Analyze(s);
                return (s, id, await SnapshotProtection.IsProtectedFileAsync(path));
            });
            if (snap is not null)
            {
                Load(snap, await PrepareAsync(snap));
                SnapshotEncrypted = encrypted;
            }
            if (identity is not null)
            {
                SetIdentity(identity);
                if (snap is null) StatusText = $"Opened identity snapshot: {AzScope.Core.Access.AccessAnalyzer.Summary(identity.Access)}";
            }
        }
        catch (Exception ex) { StatusText = $"Could not open {Path.GetFileName(path)}: {ex.Message}"; }
        finally { IsBusy = false; }
    }

    public void OpenSample() => Load(SampleEstate.Create());

    // ---------- offline mode ----------

    /// <summary>
    /// Offline mode, step 1: the read-only Azure CLI script (PowerShell 7) to run in the tenant, for example in
    /// Azure Cloud Shell. Save it as a .ps1. Throws ArgumentException when a subscription isn't a GUID.
    /// </summary>
    public static string CollectionScriptText(AzScope.Core.Offline.CollectionScriptOptions options) =>
        AzScope.Core.Offline.CollectionScript.PowerShell(options);

    /// <summary>What an offline collection can't give that a live scan can, for the dialog that offers the script.</summary>
    public static IReadOnlyList<string> CollectionLimits => AzScope.Core.Offline.CollectionScript.Limits;

    /// <summary>
    /// Offline mode, step 2: opens the zip (or folder, or manifest.json) that the script wrote. The same discovery
    /// code as a live scan runs against the recorded responses, so nothing connects to Azure.
    /// </summary>
    public async Task ImportCollectionAsync(string path, CancellationToken ct = default)
    {
        IsBusy = true;
        try
        {
            StatusText = $"Importing {Path.GetFileName(path)}";
            var progress = new Progress<string>(m => StatusText = m);
            var steps = BeginScanProgress($"Importing {Path.GetFileName(path)}");   // made on the UI thread, so it posts back here
            // An identity (Access) collection imports as its own identity snapshot and leaves the network one alone.
            if (await Task.Run(() => AzScope.Core.Offline.OfflineImport.IsIdentityCollection(path), ct))
            {
                var identity = await Task.Run(() => AzScope.Core.Offline.OfflineImport.ImportIdentityAsync(path, progress, ct), ct);
                SetIdentity(identity);
                StatusText = $"Imported identity: {AzScope.Core.Access.AccessAnalyzer.Summary(identity.Access)}";
                return;
            }
            var snap = await Task.Run(() => AzScope.Core.Offline.OfflineImport.ImportAsync(path, progress, ct, steps), ct);
            Load(snap, await PrepareAsync(snap));
        }
        catch (OperationCanceledException) { StatusText = "Import cancelled."; }
        catch (Exception ex) { StatusText = $"Could not import {Path.GetFileName(path)}: {ex.Message}"; }
        finally { EndScanProgress(); IsBusy = false; }
    }

    // One sign-in for the session: the subscription list, scans and refreshes share it.
    private readonly CredentialSession _credentials = new();
    private ScanCheckpoint? _checkpoint;
    private AuthOptions? _lastAuth;

    /// <summary>Uses this sign-in for the identity reads that follow, as a network scan does.</summary>
    public void UseSignIn(AuthOptions auth) => _lastAuth = auth;

    public async Task ScanAsync(ScanRequest req, CancellationToken ct)
    {
        IsBusy = true;
        try
        {
            _lastAuth = req.Auth;
            req.Auth.InteractivePrompt = m => StatusText = m;
            var credential = _credentials.Get(req.Auth);
            var pimCredential = _credentials.Get(DelegatedCredential.GraphToolsOptions(req.Auth));
            using var arm = new ArmClient(credential, req.Options.SingleSubscription);
            var progress = new Progress<string>(m => StatusText = m);
            var steps = BeginScanProgress("Signing in");   // made on the UI thread, so it posts back here
            // A scan stopped by an expired sign-in carries on from its checkpoint when the same scan is started again.
            var resume = _checkpoint?.OptionsKey == ScanCheckpoint.KeyFor(req.Options) ? _checkpoint : null;
            var snap = await Task.Run(() => new DiscoveryService(arm, progress, steps).ScanAsync(req.Options, ct, resume), ct);
            _checkpoint = null;
            FallthroughCredential.Describe(credential, snap);
            Load(snap, await PrepareAsync(snap));
            // Identity, when asked for, is its own scan of the same subscriptions into its own snapshot, after the
            // network one has loaded. It never fails or changes the network scan.
            if (req.IncludeAccess)
            {
                var targets = AzScope.Core.Access.AccessDiscovery.TargetsOf(snap);
                var identity = await Task.Run(() => ReadIdentityAsync(credential, arm, targets, snap.Meta.TenantIds.FirstOrDefault(), req.Options.SingleSubscription, snap.Meta.AuthMethod, progress, null, ct, pimCredential), ct);
                SetIdentity(identity);
            }
        }
        catch (ScanInterruptedException ex)
        {
            _checkpoint = ex.Checkpoint;
            StatusText = $"Scan paused ({ex.Checkpoint.Describe()}): {DelegatedCredential.CleanMessage(ex.InnerException?.Message ?? ex.Message)} Sign in again and start the same scan to carry on from here.";
        }
        catch (OperationCanceledException) { StatusText = "Scan cancelled."; }
        catch (Exception ex)
        {
            StatusText = ex.Message.Contains("AADSTS", StringComparison.Ordinal)
                ? $"Sign-in blocked: {DelegatedCredential.CleanMessage(ex.Message)} A Conditional Access policy may block this method; try the interactive browser on a managed device."
                : $"Scan failed: {DelegatedCredential.CleanMessage(ex.Message)}";
        }
        finally { EndScanProgress(); IsBusy = false; }
    }

    /// <summary>Reads identity for these subscriptions, off the UI thread. Refusals become warnings on the result.</summary>
    private static async Task<IdentitySnapshot> ReadIdentityAsync(Azure.Core.TokenCredential credential, ArmClient arm, IReadOnlyList<AzScope.Core.Access.AccessTarget> targets,
        string? tenant, string? single, string authMethod, IProgress<string> progress, IProgress<ScanProgress>? steps, CancellationToken ct,
        Azure.Core.TokenCredential? pimCredential = null)
    {
        // Entra is tenant-wide: read the sign-in's tenant, whichever subscriptions (if any) Azure RBAC covers.
        tenant = string.IsNullOrWhiteSpace(tenant) ? targets.FirstOrDefault()?.TenantId : tenant;
        using var graph = new AzScope.Core.Access.GraphClient(credential, tenant);
        // The app reads a person's audit log when they're selected, not every role holder's up front.
        return await AzScope.Core.Access.AccessDiscovery.ScanAsync(arm, targets, () => new AzScope.Core.Access.GraphDirectory(graph) { PimClient = PimClient(pimCredential, tenant) }, progress, steps, ct,
            () => new AzScope.Core.Access.EntraDiscovery(graph) { ReadAudit = false, PimClient = PimClient(pimCredential, tenant) }, single, authMethod, entraTenant: tenant);
    }

    /// <summary>
    /// Graph clients for Microsoft Graph Command Line Tools, used only when the main sign-in is refused PIM eligibility and
    /// the tenant already consented to a read permission for that app (EntraDiscovery checks first). Null: not tried.
    /// </summary>
    private static Func<IReadOnlyList<string>, AzScope.Core.Access.GraphClient>? PimClient(Azure.Core.TokenCredential? credential, string? tenant) =>
        credential is null ? null : scopes => new AzScope.Core.Access.GraphClient(credential, tenant, scopes: scopes);

    /// <summary>Raised on the UI thread when the open identity snapshot changes (scanned, opened, imported or closed).</summary>
    public event Action? IdentityChanged;

    private void SetIdentity(IdentitySnapshot? identity)
    {
        if (identity is not null) ActiveTenant = Remember(identity);
        Identity = identity;
        HasIdentity = identity is not null;
        IdentityChanged?.Invoke();
    }

    // ---------- several tenants ----------

    /// <summary>
    /// Every tenant scanned or opened this session, each with its own identity snapshot. The identity pages show the
    /// active one; switching tenants switches the snapshot (both halves).
    /// </summary>
    public System.Collections.ObjectModel.ObservableCollection<IdentityTenantItem> IdentityTenants { get; } = [];
    [ObservableProperty] private IdentityTenantItem? _activeTenant;
    public bool HasSeveralTenants => IdentityTenants.Count > 1;
    /// <summary>Tenant names from the last tenant list, so a tenant scanned by id still shows its name.</summary>
    private readonly Dictionary<string, string> _tenantNames = new(StringComparer.OrdinalIgnoreCase);

    partial void OnActiveTenantChanged(IdentityTenantItem? value)
    {
        if (value is null || ReferenceEquals(value.Snapshot, Identity)) return;
        SetIdentity(value.Snapshot);
    }

    /// <summary>The snapshot's tenant: the Entra tenant it read, else the first tenant its subscriptions belong to.</summary>
    public static string TenantOf(IdentitySnapshot s) =>
        s.Access.Entra?.TenantId is { Length: > 0 } t ? t : s.Meta.TenantIds.FirstOrDefault() ?? "";

    /// <summary>Adds the snapshot to the session's tenants, or replaces that tenant's older one. Returns its entry.</summary>
    private IdentityTenantItem Remember(IdentitySnapshot s)
    {
        var id = TenantOf(s);
        var item = OpenTenant(id);
        var label = s.Access.Entra?.TenantName is { Length: > 0 } n ? n : _tenantNames.GetValueOrDefault(id) ?? (id.Length > 0 ? id : "This tenant");
        if (item is null)
        {
            item = new IdentityTenantItem(id, label, s);
            IdentityTenants.Add(item);
            OnPropertyChanged(nameof(HasSeveralTenants));
        }
        else { item.Snapshot = s; item.Label = label; }
        return item;
    }

    /// <summary>The session's entry for a tenant: listed under it, or holding a snapshot that spans it. Scanning and remembering use the same match.</summary>
    private IdentityTenantItem? OpenTenant(string id) =>
        IdentityTenants.FirstOrDefault(i => i.TenantId.Equals(id, StringComparison.OrdinalIgnoreCase) || IdentityMergeTenants(i.Snapshot).Contains(id));

    private static IReadOnlySet<string> IdentityMergeTenants(IdentitySnapshot s) => AzScope.Core.Access.IdentityMerge.Tenants(s);

    /// <summary>Closes the active tenant's identity snapshot, leaving the network one open; another tenant scanned this session takes its place.</summary>
    public void CloseIdentity()
    {
        if (ActiveTenant is { } item) { IdentityTenants.Remove(item); OnPropertyChanged(nameof(HasSeveralTenants)); }
        var next = IdentityTenants.FirstOrDefault();
        ActiveTenant = null;   // the generated setter notifies bindings; OnActiveTenantChanged ignores null
        SetIdentity(next?.Snapshot);
    }

    /// <summary>The tenants the sign-in belongs to (ARM GET /tenants), for Scan Entra's tenant picker.</summary>
    public async Task<IReadOnlyList<AzScope.Core.Access.TenantInfo>> ListTenantsAsync(AuthOptions auth, CancellationToken ct)
    {
        auth.InteractivePrompt = m => StatusText = m;
        var credential = _credentials.Get(auth);
        var list = await Task.Run(async () =>
        {
            using var arm = new ArmClient(credential, null);
            return await AzScope.Core.Access.AzureTenants.ListAsync(arm, ct);
        }, ct);
        foreach (var t in list) if (t.Name.Length > 0 || t.Domain.Length > 0) _tenantNames[t.Id] = t.Label;
        return list;
    }

    /// <summary>The tenant the session signs in to by default (the setting, or the sign-in's home tenant when none).</summary>
    public string? DefaultTenantId => (_identityAuth ?? _lastAuth)?.TenantId is { Length: > 0 } t ? t : null;

    private AuthOptions? _identityAuth;

    /// <summary>
    /// "Scan identity": its own scan, apart from the network one. Reads Azure RBAC for one subscription, or every
    /// subscription the sign-in sees, plus Entra roles, PIM and Conditional Access, into a new identity snapshot.
    /// Uses the session's one sign-in. Read-only.
    /// </summary>
    /// <param name="tenantOnly">Entra roles, PIM and Conditional Access only, for the sign-in's tenant: no subscription is needed or read.</param>
    public async Task ScanIdentityAsync(CancellationToken ct, string? singleSubscription = null, bool tenantOnly = false)
    {
        if (tenantOnly) { await ScanEntraAsync(ct); return; }
        IsBusy = true;
        try
        {
            var auth = _lastAuth;
            if (auth is null)
            {
                var settings = await Task.Run(AzScope.App.Services.Settings.Load);
                auth = new AuthOptions { Mode = settings.AuthMode, TenantId = settings.TenantId };
            }
            auth.InteractivePrompt = m => StatusText = m;
            _identityAuth = auth;
            var credential = _credentials.Get(auth);
            var progress = new Progress<string>(m => StatusText = m);
            var steps = BeginScanProgress("Reading identity");
            var single = string.IsNullOrWhiteSpace(singleSubscription) ? null : singleSubscription.Trim();
            var identity = await Task.Run(async () =>
            {
                using var arm = new ArmClient(credential, single);
                var targets = tenantOnly ? []
                    : await new AzScope.Core.Access.AccessDiscovery(arm, null, progress).ResolveTargetsAsync(single, null, auth.TenantId, ct);
                var id = await ReadIdentityAsync(credential, arm, targets, auth.TenantId, single, DelegatedCredential.Describe(auth.Mode), progress, steps, ct, _credentials.Get(DelegatedCredential.GraphToolsOptions(auth)));
                return id;
            }, ct);
            SetIdentity(identity);
            StatusText = $"Identity read at {DateTime.Now:HH:mm}: {AzScope.Core.Access.AccessAnalyzer.Summary(identity.Access)}";
        }
        catch (OperationCanceledException) { StatusText = "Identity scan cancelled."; }
        catch (Exception ex) { StatusText = $"Identity scan failed: {DelegatedCredential.CleanMessage(ex.Message)}"; }
        finally { EndScanProgress(); IsBusy = false; }
    }

    /// <summary>
    /// "Scan Entra": Entra roles, PIM settings and Conditional Access for the sign-in's tenant. No subscription is needed
    /// or read. Replaces only the Entra half of the open identity snapshot (same tenant), keeping its resource access.
    /// </summary>
    public Task ScanEntraAsync(CancellationToken ct) => ScanHalfAsync(AzScope.Core.Access.IdentityHalf.Entra, ct);

    /// <summary>
    /// Scan Entra for each chosen tenant, one after another, with the same sign-in (a tenant that needs its own sign-in or
    /// MFA asks for it). Each tenant gets its own identity snapshot, keeping any resource access already read for it.
    /// One tenant that can't be read doesn't stop the others. The first one read is shown.
    /// </summary>
    public async Task ScanEntraAsync(IReadOnlyList<AzScope.Core.Access.TenantInfo> tenants, CancellationToken ct)
    {
        if (tenants.Count == 0) return;
        if (tenants.Count == 1 && tenants[0].Id.Length == 0) { await ScanEntraAsync(ct); return; }
        IsBusy = true;
        var failed = new List<string>();
        IdentityTenantItem? first = null;
        try
        {
            var auth = await SessionAuthAsync();
            var credential = _credentials.Get(auth);
            for (var i = 0; i < tenants.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                var t = tenants[i];
                var prefix = tenants.Count > 1 ? $"Tenant {i + 1} of {tenants.Count}, {t.Label}: " : $"{t.Label}: ";
                var progress = new Progress<string>(m => StatusText = prefix + m);
                var steps = BeginScanProgress(tenants.Count > 1 ? $"Reading Entra ({i + 1} of {tenants.Count}): {t.Label}" : $"Reading Entra: {t.Label}");
                try
                {
                    var open = OpenTenant(t.Id)?.Snapshot;   // same match as Remember, so a snapshot spanning this tenant keeps its resource half
                    var merged = await Task.Run(() => ScanHalfCoreAsync(AzScope.Core.Access.IdentityHalf.Entra, auth, credential, open, t.Id, null, null, null, progress, steps, ct, _credentials.Get(DelegatedCredential.GraphToolsOptions(auth))), ct);
                    if (merged.Access.Entra is { } e && (t.Name.Length > 0 || t.Domain.Length > 0)) e.TenantName = t.Label;
                    if (merged.Access.Entra?.RolesRead == false) failed.Add($"{t.Label} ({merged.Access.Entra.RolesNote ?? "roles couldn't be read"})");
                    var item = Remember(merged);
                    first ??= item;
                    if (ReferenceEquals(ActiveTenant, item)) SetIdentity(merged);   // the one on screen was rescanned
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex) { failed.Add($"{t.Label}: {DelegatedCredential.CleanMessage(ex.Message)}"); }
                finally { EndScanProgress(); }
            }
            if (first is not null) { ActiveTenant = first; if (!ReferenceEquals(Identity, first.Snapshot)) SetIdentity(first.Snapshot); }
            var read = tenants.Count - failed.Count;
            StatusText = failed.Count == 0
                ? $"Entra read at {DateTime.Now:HH:mm} for {(tenants.Count == 1 ? tenants[0].Label : $"{tenants.Count} tenants")}. Switch tenants at the top of the page."
                : $"Entra read for {read} of {tenants.Count} tenant{(tenants.Count == 1 ? "" : "s")}. Not read: {string.Join("; ", failed)}";
        }
        catch (OperationCanceledException) { StatusText = "Entra scan cancelled. Tenants already read are kept."; if (first is not null) ActiveTenant = first; }
        catch (Exception ex) { StatusText = $"Entra scan failed: {DelegatedCredential.CleanMessage(ex.Message)}"; }
        finally { IsBusy = false; }
    }

    private async Task<AuthOptions> SessionAuthAsync()
    {
        var auth = _lastAuth;
        if (auth is null)
        {
            var settings = await Task.Run(AzScope.App.Services.Settings.Load);
            auth = new AuthOptions { Mode = settings.AuthMode, TenantId = settings.TenantId };
        }
        auth.InteractivePrompt = m => StatusText = m;
        _identityAuth = auth;
        return auth;
    }

    /// <summary>
    /// "Scan resource access": Azure RBAC for one subscription, chosen subscriptions, every subscription under a management
    /// group, or every subscription the sign-in sees. Entra isn't read. Replaces only the resource half of the open
    /// identity snapshot (same tenant), keeping its Entra data.
    /// </summary>
    public Task ScanResourceAccessAsync(CancellationToken ct, string? singleSubscription = null, IReadOnlyCollection<string>? subscriptionIds = null, string? managementGroup = null) =>
        ScanHalfAsync(AzScope.Core.Access.IdentityHalf.Resources, ct, singleSubscription, subscriptionIds, managementGroup);

    /// <summary>One half's read for one tenant, merged into that tenant's open snapshot. Runs off the UI thread.</summary>
    private static async Task<IdentitySnapshot> ScanHalfCoreAsync(AzScope.Core.Access.IdentityHalf half, AuthOptions auth, Azure.Core.TokenCredential credential,
        IdentitySnapshot? open, string? tenantId, string? single, IReadOnlyCollection<string>? subscriptionIds, string? mg,
        IProgress<string> progress, IProgress<ScanProgress>? steps, CancellationToken ct, Azure.Core.TokenCredential? pimCredential = null)
    {
        var entra = half == AzScope.Core.Access.IdentityHalf.Entra;
        using var arm = new ArmClient(credential, single);
        using var graph = new AzScope.Core.Access.GraphClient(credential, tenantId);
        var discovery = new AzScope.Core.Access.AccessDiscovery(arm, null, progress);
        var targets = entra ? []
            : mg is not null ? await discovery.ResolveManagementGroupAsync(mg, tenantId, ct)
            : await discovery.ResolveTargetsAsync(single, subscriptionIds, tenantId, ct);
        if (!entra && targets.Count == 0) throw new InvalidOperationException(mg is not null
            ? $"No subscriptions under the management group {mg} are visible to your sign-in."
            : "No subscriptions are visible to your sign-in. If your Reader role is PIM-eligible, activate it and scan again.");
        // Entra: the app reads a person's audit log when they're selected, not every role holder's up front.
        var fresh = await AzScope.Core.Access.AccessDiscovery.ScanAsync(arm, targets, () => new AzScope.Core.Access.GraphDirectory(graph) { PimClient = PimClient(pimCredential, tenantId) }, progress, steps, ct,
            entra ? () => new AzScope.Core.Access.EntraDiscovery(graph) { ReadAudit = false, PimClient = PimClient(pimCredential, tenantId) } : null, single, DelegatedCredential.Describe(auth.Mode), entraTenant: tenantId);
        if (entra) fresh.Access.Warnings.RemoveAll(w => w.StartsWith("Tenant only", StringComparison.Ordinal));
        // A tenant given by domain is recorded by its id, from the token Graph issued for it.
        if (fresh.Access.Entra is { } e && !Guid.TryParse(e.TenantId, out _) && graph.TokenTenantId is { Length: > 0 } tid)
        {
            e.TenantId = tid;
            fresh.Meta.TenantIds = [.. fresh.Meta.TenantIds.Where(x => Guid.TryParse(x, out _)).Append(tid).Distinct(StringComparer.OrdinalIgnoreCase)];
        }
        if (mg is not null) fresh.Meta.Warnings.Add($"Resource access for the management group {mg}: {targets.Count} subscription{(targets.Count == 1 ? "" : "s")}.");
        return AzScope.Core.Access.IdentityMerge.Merge(open, fresh, half);
    }

    private async Task ScanHalfAsync(AzScope.Core.Access.IdentityHalf half, CancellationToken ct, string? singleSubscription = null,
        IReadOnlyCollection<string>? subscriptionIds = null, string? managementGroup = null)
    {
        var entra = half == AzScope.Core.Access.IdentityHalf.Entra;
        IsBusy = true;
        try
        {
            var auth = _lastAuth;
            if (auth is null)
            {
                var settings = await Task.Run(AzScope.App.Services.Settings.Load);
                auth = new AuthOptions { Mode = settings.AuthMode, TenantId = settings.TenantId };
            }
            auth.InteractivePrompt = m => StatusText = m;
            _identityAuth = auth;
            var credential = _credentials.Get(auth);
            var progress = new Progress<string>(m => StatusText = m);
            var steps = BeginScanProgress(entra ? "Reading Entra" : "Reading resource access");
            var single = string.IsNullOrWhiteSpace(singleSubscription) ? null : singleSubscription.Trim();
            var mg = string.IsNullOrWhiteSpace(managementGroup) ? null : managementGroup.Trim();
            var open = Identity;
            var merged = await Task.Run(() => ScanHalfCoreAsync(half, auth, credential, open, auth.TenantId, single, subscriptionIds, mg, progress, steps, ct, _credentials.Get(DelegatedCredential.GraphToolsOptions(auth))), ct);
            if (!ReferenceEquals(Identity, open)) return;   // another identity snapshot opened meanwhile
            SetIdentity(merged);
            StatusText = entra
                ? $"Entra read at {DateTime.Now:HH:mm}: {AzScope.Core.Access.EntraAnalyzer.Summary(merged.Access)}"
                : $"Resource access read at {DateTime.Now:HH:mm}: {AzScope.Core.Access.AccessAnalyzer.Summary(merged.Access)}";
        }
        catch (OperationCanceledException) { StatusText = entra ? "Entra scan cancelled." : "Resource access scan cancelled."; }
        catch (Exception ex) { StatusText = $"{(entra ? "Entra" : "Resource access")} scan failed: {DelegatedCredential.CleanMessage(ex.Message)}"; }
        finally { EndScanProgress(); IsBusy = false; }
    }

    /// <summary>
    /// A Microsoft Graph client for the session's sign-in and the open identity snapshot's tenant, for reads made on
    /// demand (such as one person's audit log). GET only, through the same read-only guard. The caller disposes it.
    /// </summary>
    public AzScope.Core.Access.GraphClient CreateGraphClient()
    {
        var auth = IdentityAuth();
        return new AzScope.Core.Access.GraphClient(_credentials.Get(auth), Identity?.Meta.TenantIds.FirstOrDefault() ?? auth.TenantId);
    }

    private AuthOptions IdentityAuth()
    {
        var auth = _identityAuth ?? _lastAuth ?? new AuthOptions { Mode = AzScope.App.Services.Settings.Load().AuthMode };
        auth.InteractivePrompt ??= m => StatusText = m;
        return auth;
    }

    /// <summary>
    /// A Log Analytics query client for the session's sign-in, to read one person's audit log from a Sentinel workspace.
    /// POST to a workspace's /query only, KQL only, through its own read-only guard. The caller disposes it.
    /// </summary>
    public AzScope.Core.Access.LogAnalyticsClient CreateLogAnalyticsClient()
    {
        var auth = IdentityAuth();
        return new AzScope.Core.Access.LogAnalyticsClient(_credentials.Get(auth), Identity?.Meta.TenantIds.FirstOrDefault() ?? auth.TenantId);
    }

    /// <summary>The Log Analytics workspaces in the identity snapshot's subscriptions that the sign-in can see (ARM GET). Off the UI thread.</summary>
    /// <summary>
    /// Log Analytics workspaces for the audit-log lookup: in every subscription the sign-in can see in the identity's
    /// tenant, not only the scanned ones (an Entra-only scan has none, and Sentinel usually sits in its own subscription).
    /// A single-subscription snapshot looks only in that one.
    /// </summary>
    private readonly Dictionary<string, AzScope.Core.Access.WorkspaceListing> _workspaceCache = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The Log Analytics workspaces the sign-in can see in the identity's tenant (or its one subscription), found off the
    /// UI thread and kept for the session, so choosing Log Analytics again is instant. <paramref name="refresh"/> searches again.
    /// </summary>
    public async Task<AzScope.Core.Access.WorkspaceListing> ListWorkspacesAsync(CancellationToken ct, IProgress<string>? progress = null, bool refresh = false)
    {
        if (Identity is not { } identity || identity.Meta.IsSample) return new([], 0, []);
        var scanned = identity.Access.Subscriptions.ToList();
        var single = identity.Meta.Scope.SingleSubscriptionId;
        var tenant = identity.Access.Entra?.TenantId is { Length: > 0 } t ? t : identity.Meta.TenantIds.FirstOrDefault();
        // Per sign-in as well: another account in the same session sees its own list.
        var auth = IdentityAuth();
        var key = $"{tenant}|{single}|{auth.Mode}|{auth.TenantId}|{identity.Access.CollectedBy}";
        if (!refresh && _workspaceCache.TryGetValue(key, out var cached)) return cached;
        var listing = await Task.Run(async () =>
        {
            using var arm = new ArmClient(_credentials.Get(IdentityAuth()), single);
            progress?.Report("Finding the subscriptions your sign-in can see…");
            var subs = single is not null
                ? scanned.Where(s => s.Id.Equals(single, StringComparison.OrdinalIgnoreCase)).DefaultIfEmpty(new AzScope.Core.Access.AccessSubscription { Id = single, TenantId = tenant ?? "" }).ToList()
                : await AzScope.Core.Access.LogAnalyticsWorkspaces.SearchScopeAsync(arm, tenant, scanned, ct);
            return await AzScope.Core.Access.LogAnalyticsWorkspaces.ListAsync(arm, subs, ct, progress);
        }, ct);
        _workspaceCache[key] = listing;
        return listing;
    }

    /// <summary>Opens an identity snapshot (*.identity.json), or the identity half of an older combined snapshot. The network one is left alone.</summary>
    public async Task OpenIdentityAsync(string path)
    {
        IsBusy = true;
        try
        {
            StatusText = $"Opening {Path.GetFileName(path)}";
            var identity = await Task.Run(() => IdentitySnapshot.LoadAsync(path));
            SetIdentity(identity);
            StatusText = $"Opened identity snapshot: {AzScope.Core.Access.AccessAnalyzer.Summary(identity.Access)}";
        }
        catch (Exception ex) { StatusText = $"Could not open {Path.GetFileName(path)}: {ex.Message}"; }
        finally { IsBusy = false; }
    }

    /// <summary>Imports what collect-access.ps1 collected as an identity snapshot. A network collection is refused with a reason.</summary>
    public async Task ImportIdentityAsync(string path, CancellationToken ct = default)
    {
        IsBusy = true;
        try
        {
            StatusText = $"Importing {Path.GetFileName(path)}";
            var progress = new Progress<string>(m => StatusText = m);
            var identity = await Task.Run(() => AzScope.Core.Offline.OfflineImport.ImportIdentityAsync(path, progress, ct), ct);
            SetIdentity(identity);
            StatusText = $"Imported identity: {AzScope.Core.Access.AccessAnalyzer.Summary(identity.Access)}";
        }
        catch (OperationCanceledException) { StatusText = "Import cancelled."; }
        catch (Exception ex) { StatusText = $"Could not import {Path.GetFileName(path)}: {ex.Message}"; }
        finally { IsBusy = false; }
    }

    /// <summary>Saves the open identity snapshot to its own file (*.identity.json), encrypted when snapshots are.</summary>
    public async Task<string> SaveIdentityAsync(string path)
    {
        var id = Identity ?? throw new InvalidOperationException("No identity snapshot is open.");
        bool encrypt = EncryptSnapshots && CanEncryptSnapshots;
        await Task.Run(() => id.SaveAsync(path, encrypt));
        return encrypt ? $"{path} (encrypted for your Windows account)" : path;
    }

    /// <summary>The Access module's standalone collection script (collect-access.ps1). Every choice is a parameter.</summary>
    public static string AccessScriptText() => AzScope.Core.Access.AccessCollectionScript.PowerShell();

    /// <summary>
    /// Re-reads the selected subnet's VNet, NSG, route table, NAT gateway and appliances from ARM, for when
    /// Resource Graph has not caught up with a change yet. Read-only. Keeps the selection.
    /// </summary>
    public async Task RefreshSelectedSubnetAsync(CancellationToken ct)
    {
        if (Snapshot is null || SelectedSubnet is null) return;
        if (Snapshot.Meta.IsSample) { StatusText = "The sample estate has no live resources to refresh."; return; }
        var subnetId = SelectedSubnet.Id;
        IsBusy = true;
        try
        {
            var single = Snapshot.Meta.Scope.SingleSubscriptionId;
            var auth = _lastAuth ?? new AuthOptions();
            auth.InteractivePrompt = m => StatusText = m;
            using var arm = new ArmClient(_credentials.Get(auth), single);
            var svc = new DiscoveryService(arm, new Progress<string>(m => StatusText = m));
            var snapshot = Snapshot;
            var notes = await Task.Run(() => svc.RefreshAsync(snapshot, DiscoveryService.ResourcesForSubnet(snapshot.Inventory, subnetId), ct), ct);
            Load(snapshot, await PrepareAsync(snapshot));
            SelectedSubnet = Subnets.FirstOrDefault(s => s.Id.Equals(subnetId, StringComparison.OrdinalIgnoreCase)) ?? SelectedSubnet;
            StatusText = $"Refreshed from ARM at {DateTime.Now:HH:mm}: {string.Join(" ", notes)}";
        }
        catch (OperationCanceledException) { StatusText = "Refresh cancelled."; }
        catch (Exception ex) { StatusText = $"Refresh failed: {DelegatedCredential.CleanMessage(ex.Message)}"; }
        finally { IsBusy = false; }
    }

    public async Task<IReadOnlyList<SubscriptionChoice>> ListSubscriptionsAsync(AuthOptions auth, CancellationToken ct)
    {
        auth.InteractivePrompt = m => StatusText = m;
        var credential = _credentials.Get(auth);
        using var arm = new ArmClient(credential, null);
        var progress = new Progress<string>(m => StatusText = m);
        var subs = await Task.Run(() => new DiscoveryService(arm, progress).ListSubscriptionsAsync(ct), ct);
        var method = credential is FallthroughCredential f ? f.Used : DelegatedCredential.Describe(auth.Mode);
        if (Snapshot is null && !string.IsNullOrEmpty(arm.LastUser)) SignedInText = $"Signed in as {arm.LastUser} · {method}";
        return subs;
    }

    // ---------- diagram ----------

    partial void OnEncryptSnapshotsChanged(bool value)
    {
        var settings = AzScope.App.Services.Settings.Load();
        settings.EncryptSnapshots = value;
        settings.Save();
    }

    /// <summary>
    /// Saves the open snapshot, encrypted when the setting is on. CSV tables are plain text, so they are
    /// written only when the snapshot is not encrypted. Returns what was written, for the status line.
    /// </summary>
    public async Task<string> SaveSnapshotAsync(string path)
    {
        var snap = Snapshot ?? throw new InvalidOperationException("No snapshot is open.");
        bool encrypt = EncryptSnapshots && CanEncryptSnapshots;
        await Task.Run(() => snap.SaveAsync(path, encrypt));
        if (encrypt) return $"{path} (encrypted for your Windows account; CSV tables skipped because they would be plain text)";
        var folder = Path.Combine(Path.GetDirectoryName(path)!, Path.GetFileNameWithoutExtension(path) + "-csv");
        var request = new ExportRequest { CsvFolder = folder, GuardrailsOff = AzScope.App.Services.Settings.Load().GuardrailsOff };
        await Task.Run(() => Exporter.WriteAsync(snap, request));
        return $"{path} and {folder}";
    }
    partial void OnShowInternetChanged(bool value) => DiagramChanged?.Invoke();
    partial void OnShowOnPremChanged(bool value) => DiagramChanged?.Invoke();
    partial void OnShowEastWestChanged(bool value) => DiagramChanged?.Invoke();
    partial void OnShowPeeringChanged(bool value) => DiagramChanged?.Invoke();
    partial void OnShowInboundChanged(bool value) => DiagramChanged?.Invoke();
    partial void OnSplitDnatRulesChanged(bool value)
    {
        StatusText = value ? "Each DNAT rule starts at its own point, listing its sources, with its line running through the firewall to its target." : "DNAT rules grouped into one line per firewall; hover it to see each rule.";
        RebuildDiagram();
    }

    public HashSet<DiagramLayer> HiddenLayers()
    {
        var h = new HashSet<DiagramLayer>();
        if (!ShowInternet) h.Add(DiagramLayer.Internet);
        if (!ShowOnPrem) h.Add(DiagramLayer.OnPremises);
        if (!ShowEastWest) h.Add(DiagramLayer.EastWest);
        if (!ShowPeering) h.Add(DiagramLayer.Peering);
        if (!ShowInbound) h.Add(DiagramLayer.Inbound);
        return h;
    }

    private int _diagramVersion;

    private async void RebuildDiagram()
    {
        if (Snapshot is not { } snap) return;
        var opts = new LayoutOptions { FoldSpokesAbove = FoldSpokesAbove, SplitDnatRules = SplitDnatRules, Arrangement = (DiagramArrangement)ArrangementIndex, View = DiagramView };
        opts.Subscriptions = SubscriptionPicker.SelectedIds;
        // Copies: the build runs on another thread.
        if (_expandedGroups.Count > 0) opts.ExpandedGroups = new(_expandedGroups, StringComparer.Ordinal);
        if (_foldOverrides.Count > 0) opts.FoldOverrides = new(_foldOverrides, StringComparer.OrdinalIgnoreCase);
        int version = ++_diagramVersion;
        Diagram built;
        if (opts.Subscriptions is null && opts.ExpandedGroups is null && opts.FoldOverrides is null && !opts.SplitDnatRules && opts.Arrangement == DiagramArrangement.Auto && opts.View == DiagramView.All
            && _prebuilt is { } ready) built = ready;
        else
        {
            // Layout and line routing can take a moment on a large estate: build it off the UI thread.
            try { built = await Task.Run(() => DiagramLayout.Build(snap, opts)); }
            catch (Exception ex) { StatusText = $"Could not draw the diagram: {ex.Message}"; return; }
            if (version != _diagramVersion || !ReferenceEquals(snap, Snapshot)) return; // a newer filter or snapshot won
        }
        Diagram = built;
        // "Collapse all" once nothing is folded and there is something to fold; otherwise "Expand all".
        CanExpandOrCollapse = built.Shapes.Any(s => DiagramLayout.IsSpoke(s) || DiagramLayout.IsGroupId(s.Id));
        AllOpen = CanExpandOrCollapse && !built.Shapes.Any(s => DiagramLayout.IsFolded(s) || (DiagramLayout.IsGroupId(s.Id) && s.Label != "Show fewer"));
        var subs = Diagram.Shapes.Count(s => s.Kind == ShapeKind.Subscription);
        var vnets = Diagram.Shapes.Count(s => s.Kind == ShapeKind.Vnet);
        var subnets = Diagram.Shapes.Count(s => s.Kind == ShapeKind.Subnet);
        DiagramSummary = $"{subs} subscription{(subs == 1 ? "" : "s")} · {vnets} VNet{(vnets == 1 ? "" : "s")} · {subnets} subnets shown{(built.Arrangement == DiagramArrangement.HubAndSpoke ? " · hub and spoke" : "")}";
        ArrangementReason = built.ArrangementReason;
        DiagramChanged?.Invoke();
    }

    /// <summary>
    /// Remembers that a diagram shape was dragged and redraws with its lines routed round the new spot. The move is kept
    /// in the snapshot, so it carries into exports and is saved with it. It only changes this drawing, never Azure.
    /// </summary>
    public void MoveShape(string shapeId, double dx, double dy)
    {
        if (Snapshot is null) return;
        var offsets = Snapshot.DiagramOffsets ??= new(StringComparer.OrdinalIgnoreCase);
        if (!offsets.TryGetValue(shapeId, out var o)) offsets[shapeId] = o = new ShapeOffset();
        o.Dx += dx; o.Dy += dy;
        _prebuilt = null;
        StatusText = "Moved on the diagram. Save the snapshot to keep this layout.";
        RebuildDiagram();
    }

    // ---------- "N more resources" groups ----------

    private readonly HashSet<string> _expandedGroups = new(StringComparer.Ordinal);

    /// <summary>Spokes folded (true) or opened (false) by hand, by subscription shape id.</summary>
    private readonly Dictionary<string, bool> _foldOverrides = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Nothing on the diagram is folded (no spoke card, no "N more resources"): the toolbar offers "Collapse all" instead of "Expand all".</summary>
    [ObservableProperty] private bool _allOpen;

    /// <summary>The diagram has a spoke or a "N more resources" group, so Expand all / Collapse all has something to do.</summary>
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(ExpandAllGroupsCommand))] private bool _canExpandOrCollapse;

    /// <summary>
    /// Opens a "N more resources" group so every resource in the subnet is drawn, or folds an open one ("Show fewer")
    /// back. Only this drawing changes; the layout is rebuilt off the UI thread.
    /// </summary>
    public void ToggleGroup(string groupId)
    {
        if (!DiagramLayout.IsGroupId(groupId) || Snapshot is null) return;
        bool open = _expandedGroups.Add(groupId);
        if (!open) _expandedGroups.Remove(groupId);
        StatusText = open ? "Showing every resource in that subnet. Click Show fewer to fold them again." : "Folded back into a summary.";
        RebuildDiagram();
    }

    /// <summary>Opens a folded spoke so its VNets and subnets are drawn, or folds an open one back to its card.</summary>
    public void ToggleSpoke(string subscriptionShapeId)
    {
        if (Diagram?.Find(subscriptionShapeId) is not { } shape || !DiagramLayout.IsSpoke(shape)) return;
        bool fold = !DiagramLayout.IsFolded(shape);
        _foldOverrides[shape.Id] = fold;
        StatusText = fold ? $"Folded {shape.Label}. Click its card to open it again." : $"Opened {shape.Label}. Fold it again from the button in its header.";
        RebuildDiagram();
    }

    /// <summary>
    /// Opens every folded spoke and every "N more resources" group, or, when nothing is folded, folds them all back.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanExpandOrCollapse))]
    private void ExpandAllGroups()
    {
        if (Diagram is null || Snapshot is null) return;
        var spokes = Diagram.Shapes.Where(DiagramLayout.IsSpoke).Select(s => s.Id).ToList();
        if (AllOpen)
        {
            _expandedGroups.Clear();
            foreach (var id in spokes) _foldOverrides[id] = true;
            StatusText = spokes.Count > 0 ? "Every spoke and resource group folded." : "Every group folded back into a summary.";
        }
        else
        {
            // Groups inside folded spokes are not drawn yet, so open every subnet's groups.
            foreach (var sn in Snapshot.Inventory.VirtualNetworks.SelectMany(v => v.Subnets))
                foreach (var g in DiagramLayout.GroupIds(sn.Id)) _expandedGroups.Add(g);
            foreach (var id in spokes) _foldOverrides[id] = false;
            StatusText = "Showing every spoke and every resource.";
        }
        RebuildDiagram();
    }

    /// <summary>Puts every dragged shape back where the automatic layout puts it.</summary>
    [RelayCommand]
    private void ResetLayout()
    {
        if (Snapshot?.DiagramOffsets is not { Count: > 0 }) return;
        Snapshot.DiagramOffsets = null;
        _prebuilt = null;
        StatusText = "Diagram layout reset.";
        RebuildDiagram();
    }

    public void SelectSubnetById(string id)
    {
        var s = Subnets.FirstOrDefault(x => x.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
        if (s is not null) SelectedSubnet = s;
    }

    partial void OnSelectedSubnetChanged(SubnetItem? value)
    {
        InternetSteps.Clear(); OnPremSteps.Clear(); EastWestLines.Clear(); RouteRows.Clear();
        if (value is null || Snapshot is null) return;
        var p = Snapshot.Paths.First(x => x.SubnetId == value.Id);
        TraceTitle = $"{p.SubnetName}  {p.Prefix}";
        TraceSubtitle = $"{value.Subscription} › {value.Vnet}";
        InternetSummary = p.InternetPath.Summary;
        InternetClass = Describe(p.Internet);
        OnPremSummary = p.OnPremisesPath.Summary;
        TraceNsg = p.InternetPath.NsgVerdict ?? "";
        TraceRoute = p.InternetPath.DecidingRoute is { } r ? $"{r.Source} route {r.AddressPrefix} → {r.NextHopType}{(r.NextHopIp is null ? "" : " " + r.NextHopIp)}{(r.RouteName is null ? "" : $" ({r.RouteName})")}" : "No matching route";
        TraceVerified = p.Verified ? "Verified: effective routes" : "Computed from UDRs and system routes";
        TraceBypass = p.PolicyCheck == "Bypass";
        TracePartlyOutside = p.InternetPath.PartlyOutsideScope || p.OnPremisesPath.PartlyOutsideScope;
        foreach (var h in p.InternetPath.Hops) InternetSteps.Add(new PathStep(h.Label, h.Detail, h.External));
        foreach (var h in p.OnPremisesPath.Hops) OnPremSteps.Add(new PathStep(h.Label, h.Detail, h.External));
        foreach (var e in p.EastWest) EastWestLines.Add($"{e.RemoteVnetName}: {e.Summary}{(e.PartlyOutsideScope ? " (outside scope)" : "")}");

        var winner = RouteResolver.Match(p.RouteTable, ProbeOrDefault());
        foreach (var rt in p.RouteTable.OrderBy(x => x.State == "Active" ? 0 : 1).ThenBy(x => PrefixLen(x.AddressPrefix)))
            RouteRows.Add(new RouteRow(rt.Source, rt.AddressPrefix, rt.NextHopType, rt.NextHopIp ?? "", rt.State, rt.Note ?? rt.RouteName ?? "", ReferenceEquals(rt, winner)));
        var sn = _index!.Subnets[p.SubnetId];
        var rtName = sn.RouteTableId is null ? "no route table" : $"route table {ResourceIds.NameOf(sn.RouteTableId)}";
        var bgp = sn.RouteTableId is not null && _index.RouteTables.TryGetValue(sn.RouteTableId, out var table) && table.DisableBgpRoutePropagation ? " · BGP propagation off" : "";
        RoutesHeader = $"Routes for {p.SubnetName} · {rtName}{bgp}" + (p.SampleNicId is null ? "" : $" · NIC {ResourceIds.NameOf(p.SampleNicId)}");
        UpdateRouteProbe();
    }

    private static int PrefixLen(string p) => IpPrefix.TryParse(p, out var x) ? -x.Length : 0;

    // ---------- routes ----------

    partial void OnRouteProbeChanged(string value) => UpdateRouteProbe();

    private string ProbeOrDefault() => IpPrefix.TryParse(RouteProbe, out _) ? RouteProbe.Trim() : "8.8.8.8";

    private void UpdateRouteProbe()
    {
        if (Snapshot is null || SelectedSubnet is null) return;
        var p = Snapshot.Paths.First(x => x.SubnetId == SelectedSubnet.Id);
        var probe = ProbeOrDefault();
        var r = RouteResolver.Match(p.RouteTable, probe);
        RouteProbeResult = r is null ? $"No route matches {probe}: traffic is dropped."
            : $"{probe} → {r.Source} route {r.AddressPrefix}, next hop {r.NextHopType}{(r.NextHopIp is null ? "" : " " + r.NextHopIp)}{Owner(r.NextHopIp)}";
        for (int i = 0; i < RouteRows.Count; i++)
        {
            var row = RouteRows[i];
            bool win = r is not null && row.Prefix == r.AddressPrefix && row.Source == r.Source && row.State == "Active" && row.NextHopType == r.NextHopType;
            if (row.IsWinner != win) RouteRows[i] = row with { IsWinner = win };
        }
    }

    private string Owner(string? ip) => _index?.OwnerOf(ip) is { } o ? $" ({o.Name})" : "";

    // ---------- egress ----------

    partial void OnEgressFilterChanged(string value) => BuildEgress();
    partial void OnEgressOnlyIssuesChanged(bool value) => BuildEgress();

    private void BuildEgress()
    {
        EgressRows.Clear();
        if (Snapshot is null || _index is null) return;
        foreach (var p in Snapshot.Paths)
        {
            if (EgressOnlyIssues && p.PolicyCheck != "Bypass" && p.Internet is not (InternetEgress.Blocked or InternetEgress.NoOutbound) && p.OnPremises != OnPremRoute.NoRoute) continue;
            var row = new EgressRow(p.SubnetId, _index.SubscriptionName(p.SubscriptionId), ResourceIds.NameOf(p.VnetId), p.SubnetName, p.Prefix,
                p.InternetPath.Summary, Describe(p.Internet), Csv.NextHop(p.InternetPath.DecidingRoute), p.InternetPath.NsgVerdict ?? "",
                p.OnPremisesPath.Summary, p.PolicyNote, p.PolicyCheck, p.Verified ? "Verified" : "Computed");
            if (EgressFilter.Length > 0 && !$"{row.Subscription} {row.Vnet} {row.Subnet} {row.Prefix} {row.Internet} {row.OnPrem}".Contains(EgressFilter, StringComparison.OrdinalIgnoreCase)) continue;
            EgressRows.Add(row);
        }
        int bypass = Snapshot.Paths.Count(p => p.PolicyCheck == "Bypass");
        BypassCount = bypass;
        EgressHeadline = bypass == 0 ? "No subnet bypasses the firewall" : $"{bypass} subnet{(bypass == 1 ? "" : "s")} bypass{(bypass == 1 ? "es" : "")} the firewall";
    }

    // ---------- firewall ----------

    partial void OnSelectedFirewallChanged(OptionItem? value) => BuildFirewall();
    partial void OnFirewallSearchChanged(string value) => BuildFirewall();
    partial void OnFlowSourceChanged(string value) => BuildFirewall();
    partial void OnFlowDestinationChanged(string value) => BuildFirewall();
    partial void OnFlowPortChanged(string value) => BuildFirewall();

    private void BuildFirewall()
    {
        FirewallRuleRows.Clear();
        FlowResult = "";
        if (_index is null || SelectedFirewall?.Id is not { } id || !_index.Firewalls.TryGetValue(id, out var fw)) { FirewallHeader = "No Azure Firewall in this snapshot"; return; }
        var fr = new FirewallRules(_index);
        var rules = fr.Flatten(fw);
        FlatRule? hit = null;
        bool hasFlow = FlowSource.Length > 0 || FlowDestination.Length > 0 || FlowPort.Length > 0;
        if (hasFlow)
        {
            hit = fr.FirstMatch(rules.Where(r => r.Action != "DNAT"), new FlowQuery(NullIfEmpty(FlowSource), NullIfEmpty(FlowDestination), int.TryParse(FlowPort, out var port) ? port : null, null));
            FlowResult = hit is null ? "No rule matches: the flow falls through to the implicit deny."
                : $"First match: rule {hit.Rule.Name} in {hit.GroupName} › {hit.CollectionName} ({hit.Action}), processing order {hit.Order}.";
        }
        foreach (var r in rules.Where(r => FirewallRules.TextMatches(r, FirewallSearch)))
            FirewallRuleRows.Add(new FirewallRuleRow(r.Order, r.PolicyName, r.Inherited, r.GroupName, r.CollectionName, r.Action, r.Rule.Name,
                r.Rule.RuleType.Replace("Rule", ""), string.Join(", ", r.Sources), string.Join(", ", r.Destinations),
                string.Join(", ", r.Rule.DestinationPorts.Concat(r.Rule.Protocols.Where(p => p.Contains(':')))), ReferenceEquals(r, hit)));
        var policy = fw.FirewallPolicyId is null ? "classic rules" : $"policy {ResourceIds.NameOf(fw.FirewallPolicyId)}"
            + (_index.Policies.TryGetValue(fw.FirewallPolicyId, out var pol) && pol.BasePolicyId is not null ? $", inherits {ResourceIds.NameOf(pol.BasePolicyId)}" : "");
        FirewallHeader = $"{fw.Name} · {fw.SkuTier} · {policy} · threat intel {fw.ThreatIntelMode} · {rules.Count} rules";
    }

    // ---------- inbound flows ----------

    partial void OnInboundSearchChanged(string value) => FilterInbound();
    partial void OnInboundOnlyInternetChanged(bool value) => FilterInbound();

    /// <summary>Works out the inbound flows from the snapshot's firewall rules. The snapshot only; nothing is read from Azure.</summary>
    private async void BuildInbound()
    {
        InboundNotes.Clear();
        var index = _index;
        if (index is null) { _inboundAll = []; FilterInbound(); return; }
        InboundHeadline = "Working out the inbound flows…";
        // Rule expansion can take a moment on a large policy set: off the UI thread, like the diagram.
        (List<InboundFlowRow> Rows, List<string> Notes, string Summary) built;
        try
        {
            built = await Task.Run(() =>
            {
                var analyzer = new InboundFlowAnalyzer(index);
                var flows = analyzer.Run();
                return (flows.Select(InboundFlowRow.From).ToList(), analyzer.Notes.ToList(), InboundFlowAnalyzer.Summary(flows));
            });
        }
        catch (Exception ex) { InboundHeadline = $"Could not work out the inbound flows: {ex.Message}"; return; }
        if (!ReferenceEquals(index, _index)) return;   // another snapshot opened meanwhile
        _inboundAll = built.Rows;
        foreach (var n in built.Notes) InboundNotes.Add(n);
        InboundHeadline = built.Summary;
        FilterInbound();
    }

    private void FilterInbound()
    {
        InboundFlowRows.Clear();
        var text = InboundSearch.Trim();
        foreach (var r in _inboundAll)
        {
            if (InboundOnlyInternet && r.SourceKind is not ("Any" or "Internet")) continue;
            if (text.Length > 0 && !new[] { r.Firewall, r.Policy, r.Collection, r.Rule, r.Source, r.Destination, r.Target, r.TargetWhere, r.Ports }
                    .Any(x => x.Contains(text, StringComparison.OrdinalIgnoreCase))) continue;
            InboundFlowRows.Add(r);
        }
        InboundEmptyText = InboundFlowRows.Count > 0 ? ""
            : _index is null ? "Open a snapshot to see the inbound traffic its firewall rules allow."
            : _inboundAll.Count == 0 ? "No firewall rule lets traffic in from outside the scanned VNets. DNAT rules, and network or application rules with an outside source and an inside destination, would show here."
            : "Nothing matches the filter.";
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    // ---------- NSG ----------

    partial void OnSelectedNsgChanged(OptionItem? value)
    {
        NsgRows.Clear();
        if (value?.Id is { } eid && eid.StartsWith(EffectivePrefix, StringComparison.Ordinal)) { ShowEffectiveNsg(eid[EffectivePrefix.Length..]); return; }
        if (_index is null || value?.Id is not { } id || !_index.Nsgs.TryGetValue(id, out var nsg)) { NsgHeader = ""; return; }
        var risky = NsgEvaluator.RiskyInbound(nsg).ToHashSet();
        var shadowed = NsgEvaluator.Shadowed(nsg);
        foreach (var r in nsg.Rules.Concat(NsgEvaluator.DefaultRules).OrderBy(r => r.Direction).ThenBy(r => r.Priority))
            NsgRows.Add(new NsgRuleRow(r.Priority, r.Name, r.Direction, r.Access, r.Protocol, string.Join(", ", r.SourceAddressPrefixes),
                string.Join(", ", r.DestinationAddressPrefixes), string.Join(", ", r.DestinationPortRanges), r.IsDefault, risky.Contains(r),
                risky.Contains(r) ? "Open to the internet" : shadowed.TryGetValue(r, out var by) ? $"Never matches: covered by {by.Name} ({by.Priority})" : ""));
        var attached = Snapshot!.Inventory.VirtualNetworks.SelectMany(v => v.Subnets).Where(s => string.Equals(s.NetworkSecurityGroupId, id, StringComparison.OrdinalIgnoreCase)).Select(s => s.Name)
            .Concat(Snapshot.Inventory.NetworkInterfaces.Where(n => string.Equals(n.NetworkSecurityGroupId, id, StringComparison.OrdinalIgnoreCase)).Select(n => n.Name)).ToList();
        NsgHeader = $"{nsg.Name} · attached to {(attached.Count == 0 ? "nothing" : string.Join(", ", attached))}";
    }

    private const string EffectivePrefix = "effective:";

    /// <summary>Shows the rules Azure applies to one NIC, in evaluation order: inbound subnet NSG then NIC NSG, outbound the reverse.</summary>
    private void ShowEffectiveNsg(string nicId)
    {
        if (Snapshot?.Inventory.EffectiveNsgs.TryGetValue(nicId, out var groups) != true || groups is null) { NsgHeader = ""; return; }
        static int Stage(EffectiveNsg g, string direction) =>
            (g.AssociatedSubnetId is not null) == direction.Equals("Inbound", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
        var rows = groups.SelectMany(g => g.Rules.Select(r => (g, r)))
            .OrderBy(x => x.r.Direction).ThenBy(x => Stage(x.g, x.r.Direction)).ThenBy(x => x.r.Priority);
        foreach (var (g, r) in rows)
        {
            var from = $"{ResourceIds.NameOf(g.NsgId)} on {(g.AssociatedSubnetId is not null ? "subnet " + ResourceIds.NameOf(g.AssociatedSubnetId) : "NIC")}";
            var risky = !r.IsDefault && r.Direction.Equals("Inbound", StringComparison.OrdinalIgnoreCase) && r.Access.Equals("Allow", StringComparison.OrdinalIgnoreCase)
                && r.SourceAddressPrefixes.Any(p => p is "*" or "0.0.0.0/0" || p.Equals("Internet", StringComparison.OrdinalIgnoreCase));
            NsgRows.Add(new NsgRuleRow(r.Priority, r.Name, r.Direction, r.Access, r.Protocol, string.Join(", ", r.SourceAddressPrefixes),
                string.Join(", ", r.DestinationAddressPrefixes), string.Join(", ", r.DestinationPortRanges), r.IsDefault, risky,
                risky ? $"Open to the internet · {from}" : from));
        }
        NsgHeader = groups.Count == 0
            ? $"{ResourceIds.NameOf(nicId)} · no NSG applies: all traffic is allowed"
            : $"{ResourceIds.NameOf(nicId)} · effective rules from Azure ({string.Join(", ", groups.Select(g => ResourceIds.NameOf(g.NsgId)))})";
    }

    // ---------- hybrid and findings ----------

    private void BuildHybrid()
    {
        HybridRows.Clear();
        if (Snapshot is null || _index is null) return;
        var inv = Snapshot.Inventory;
        foreach (var g in inv.Gateways.OrderBy(g => g.Name))
            HybridRows.Add(new HybridRow(g.IsExpressRoute ? "ExpressRoute gateway" : "VPN gateway", g.Name,
                $"{g.Sku}{(g.ActiveActive ? " · active-active" : "")}{(g.BgpAsn is null ? "" : $" · ASN {g.BgpAsn}")} · {ResourceIds.NameOf(g.VnetId)}", ""));
        foreach (var rs in inv.VirtualHubs.Where(h => h.IsRouteServer).OrderBy(h => h.Name))
        {
            HybridRows.Add(new HybridRow("Route Server", rs.Name,
                $"{string.Join(", ", rs.RouterIps)}{(rs.RouterAsn is null ? "" : $" · ASN {rs.RouterAsn}")} · {_index.VnetOfRouteServer(rs)?.Name ?? "VNet not in scan"}",
                rs.BgpPeers is null ? "peers not read" : $"{rs.BgpPeers.Count} BGP peer{(rs.BgpPeers.Count == 1 ? "" : "s")}"));
            foreach (var p in rs.BgpPeers ?? [])
                HybridRows.Add(new HybridRow("Route Server peer", p.Name, $"{p.PeerIp}{(p.PeerAsn is null ? "" : $" · ASN {p.PeerAsn}")} · {rs.Name}",
                    inv.LearnedRoutes.TryGetValue(p.Id, out var lr) ? $"{lr.Count} routes learned" : ""));
        }
        foreach (var c in inv.Connections.OrderBy(c => c.Name))
            HybridRows.Add(new HybridRow($"{c.ConnectionType} connection", c.Name,
                $"{ResourceIds.NameOf(c.GatewayId ?? "")} → {ResourceIds.NameOf(c.ExpressRouteCircuitId ?? c.LocalNetworkGatewayId ?? "")}{(c.EnableBgp ? " · BGP" : "")}", c.ConnectionStatus));
        foreach (var c in inv.Circuits.OrderBy(c => c.Name))
            HybridRows.Add(new HybridRow("ExpressRoute circuit", c.Name, $"{c.ServiceProvider} {c.PeeringLocation} · {c.BandwidthMbps} Mbps · {string.Join(", ", c.Peerings)}", c.ServiceProviderProvisioningState));
        foreach (var l in inv.LocalGateways.OrderBy(l => l.Name))
            HybridRows.Add(new HybridRow("Local network gateway", l.Name, string.Join(", ", l.AddressPrefixes) + (l.BgpAsn is null ? "" : $" · ASN {l.BgpAsn}"), ""));
        foreach (var (gw, routes) in inv.LearnedRoutes.OrderBy(k => k.Key))
            foreach (var r in routes)
                HybridRows.Add(new HybridRow("Learned route", r.Network, $"via {r.NextHop} · {r.Origin}{(r.AsPath is null ? "" : $" · AS path {r.AsPath}")} · {ResourceIds.NameOf(gw)}", ""));
    }

    // Resources the internet can reach (entry points, targets and their subnets), from the Exposure analysis.
    private HashSet<string> _exposedIds = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Show only findings the internet can reach (inbound exposure).</summary>
    [ObservableProperty] private bool _findingsOnlyInbound;
    partial void OnFindingsOnlyInboundChanged(bool value) => BuildFindings();

    /// <summary>Show only findings on subnets that reach the internet without the firewall (outbound bypass).</summary>
    [ObservableProperty] private bool _findingsOnlyBypass;
    partial void OnFindingsOnlyBypassChanged(bool value) => BuildFindings();

    /// <summary>Called when the Exposure analysis finishes, so findings on exposed resources sort first.</summary>
    public void SetExposed(IEnumerable<string> resourceIds)
    {
        _exposedIds = new HashSet<string>(resourceIds, StringComparer.OrdinalIgnoreCase);
        BuildFindings();
    }

    public IReadOnlyList<string> FindingSeverities { get; } = ["All severities", "High", "Medium", "Low", "Info"];
    [ObservableProperty] private string _findingSeverity = "All severities";
    [ObservableProperty] private string _findingSearch = "";
    partial void OnFindingSeverityChanged(string value) => BuildFindings();
    partial void OnFindingSearchChanged(string value) => BuildFindings();

    private void BuildFindings()
    {
        FindingRows.Clear();
        if (Snapshot is null) return;
        var exposure = new FindingExposure(_exposedIds, FindingExposure.BypassSubnets(Snapshot), SubnetIdOf);
        // Inbound first ("we care about exposure"), then outbound bypass, keeping the analyser's severity order within each group.
        var rows = Snapshot.Findings
            .Select(f => new FindingRow(f.Severity.ToString(), f.Code, f.Title, f.Detail, f.ResourceId, f.Inferred, exposure.Of(f.ResourceId)))
            .OrderBy(r => FindingExposure.Rank(r.Exposure))
            .ToList();
        var query = FindingSearch.Trim();
        foreach (var r in rows)
        {
            if (!FindingExposure.Passes(r.Exposure, FindingsOnlyInbound, FindingsOnlyBypass)) continue;
            if (FindingSeverity != "All severities" && r.Severity != FindingSeverity) continue;
            if (query.Length > 0 && !new[] { r.Title, r.Detail, r.Code, r.ResourceId }
                .Any(text => text?.Contains(query, StringComparison.OrdinalIgnoreCase) == true)) continue;
            FindingRows.Add(r);
        }
        var high = Snapshot.Findings.Count(f => f.Severity == Severity.High);
        var inbound = rows.Count(r => r.Inbound);
        var bypass = rows.Count(r => r.Bypass);
        FindingsHeadline = $"{FindingRows.Count} of {Snapshot.Findings.Count} findings · {high} high · {inbound} the internet can reach · {bypass} on subnets that reach the internet without the firewall";
    }

    private void BuildDns()
    {
        DnsVnetRows.Clear(); DnsZoneRows.Clear(); DnsForwardRows.Clear();
        if (_index is null) return;
        foreach (var v in DnsResolution.Vnets(_index))
            DnsVnetRows.Add(new DnsVnetRow(v.VnetName, _index.SubscriptionName(v.SubscriptionId), v.Servers, v.ServedBy,
                v.Zones.Count == 0 ? "none" : string.Join(", ", v.Zones), v.Note, v.Forwarding));
        foreach (var z in DnsResolution.Zones(_index))
            DnsZoneRows.Add(new DnsZoneRow(z.ZoneName, _index.SubscriptionName(z.SubscriptionId), z.LinkedVnetNames.Count == 0 ? "not linked" : string.Join(", ", z.LinkedVnetNames)));
        foreach (var f in DnsResolution.Rules(_index))
            DnsForwardRows.Add(new DnsForwardRow(f.Ruleset, _index.SubscriptionName(f.SubscriptionId), f.Domain, f.Targets, f.TargetsWhere, f.Enabled ? "Enabled" : "Disabled",
                f.LinkedVnetNames.Count == 0 ? "not linked" : string.Join(", ", f.LinkedVnetNames)));
    }

    // ---------- compare ----------

    /// <summary>Compares the open snapshot (as "after") with an earlier one loaded from disk.</summary>
    public async Task CompareWithAsync(string path)
    {
        if (Snapshot is null) return;
        try
        {
            var current = Snapshot;
            var (other, comparison) = await Task.Run(async () =>
            {
                var o = await AzScope.Core.Model.Snapshot.LoadAsync(path);
                return (o, SnapshotDiff.Compare(o, current));
            });
            _comparison = comparison;
            HasComparison = true;
            ChangesHeadline = $"Since {other.Meta.TakenAt.ToLocalTime():dd MMM yyyy, HH:mm}: {_comparison.Summary}";
            ChangesNotes = string.Join(" ", _comparison.Notes);
            BuildChanges();
            StatusText = $"Compared with {System.IO.Path.GetFileName(path)}: {_comparison.Summary}";
        }
        catch (Exception ex) { StatusText = $"Could not compare: {ex.Message}"; }
    }

    public string? ChangesCsv() => _comparison is null ? null : SnapshotDiff.ToCsv(_comparison);

    private void ClearComparison()
    {
        _comparison = null;
        HasComparison = false;
        ChangeRows.Clear();
        ChangesNotes = "";
        ChangesHeadline = "Compare the open snapshot with an earlier one to see what changed.";
    }

    partial void OnChangesFilterChanged(string value) => BuildChanges();
    partial void OnChangesOnlyReviewChanged(bool value) => BuildChanges();

    private void BuildChanges()
    {
        ChangeRows.Clear();
        if (_comparison is null) return;
        var q = ChangesFilter.Trim();
        foreach (var c in _comparison.Changes)
        {
            if (ChangesOnlyReview && !c.Regression) continue;
            if (q.Length > 0 && !new[] { c.Name, c.Area, c.Detail, c.ResourceId }
                .Any(text => text?.Contains(q, StringComparison.OrdinalIgnoreCase) == true)) continue;
            ChangeRows.Add(new ChangeRow(c.Kind.ToString(), c.Area, c.Name, c.Detail, c.Regression, c.ResourceId));
        }
    }

    public static string Describe(InternetEgress e) => PathLabels.Internet(e);

    private static string CoverageName(Coverage c) => c switch
    {
        Coverage.Full => "with effective routes",
        Coverage.ReadOnly => "read only",
        Coverage.None => "no access",
        _ => "unknown",
    };
}

public sealed class ScanRequest
{
    public AuthOptions Auth { get; init; } = new();
    public ScanOptions Options { get; init; } = new();
    /// <summary>Read Azure RBAC (the Access module) after the network scan, with the same sign-in.</summary>
    public bool IncludeAccess { get; init; }
}

/// <summary>One tenant scanned or opened this session, and its identity snapshot, for the tenant switcher.</summary>
public sealed partial class IdentityTenantItem(string tenantId, string label, IdentitySnapshot snapshot) : ObservableObject
{
    public string TenantId { get; } = tenantId;
    [ObservableProperty] private string _label = label;
    public IdentitySnapshot Snapshot { get; set; } = snapshot;
    public override string ToString() => Label;
}
