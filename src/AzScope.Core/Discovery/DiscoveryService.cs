using System.Text.Json;
using System.Text.RegularExpressions;
using AzScope.Core.Analysis;
using AzScope.Core.Model;

namespace AzScope.Core.Discovery;

public sealed class ScanOptions
{
    /// <summary>Scan only this subscription (id or display name). Skips tenant and subscription enumeration.</summary>
    public string? SingleSubscription { get; set; }
    /// <summary>When not in single mode: the subscriptions to scan (empty means all visible).</summary>
    public List<string> SubscriptionIds { get; set; } = [];
    public string? TenantId { get; set; }
    /// <summary>Opt-in: effective routes per NIC and BGP-learned routes (needs the custom role).</summary>
    public bool IncludeEffectiveState { get; set; }
    /// <summary>With effective state, also list the Network Manager security admin rules on each VNet. Off when importing an older collection.</summary>
    public bool ReadAdminRules { get; set; } = true;
    /// <summary>
    /// Read Front Door routes, custom domains and WAF associations per endpoint. An offline collection made before the
    /// script read them turns this off, so the import keeps the profile-level view instead of missing reads.
    /// </summary>
    public bool ReadFrontDoorRoutes { get; set; } = true;
    /// <summary>Opt-in: read referenced out-of-scope resources by id, without enumerating their subscription.</summary>
    public bool FollowReferences { get; set; }
    /// <summary>
    /// From this many subscriptions, Defender for Cloud recommendations are read with one Resource Graph query
    /// (<see cref="DiscoveryService.DefenderGraphQuery"/>) instead of one assessment list per subscription.
    /// An import uses what the collection script used (never, for collections made before it could).
    /// </summary>
    public int DefenderGraphFrom { get; set; } = DiscoveryService.DefenderGraphFromDefault;
    public string AuthDescription { get; set; } = "";
}

/// <param name="TenantId">The subscription's own tenant.</param>
/// <param name="ListedVia">The tenant whose sign-in listed it; differs from TenantId for Azure Lighthouse delegations.</param>
public sealed record SubscriptionChoice(string Id, string Name, string TenantId, string State, string? ListedVia = null)
{
    public bool IsLighthouse => ListedVia is not null && !ListedVia.Equals(TenantId, StringComparison.OrdinalIgnoreCase);
}

/// <summary>Pulls the network inventory via Resource Graph, then fills in detail via ARM.</summary>
public sealed class DiscoveryService(ArmClient arm, IProgress<string>? progress = null, IProgress<ScanProgress>? steps = null)
{
    private ScanProgressTracker _steps = new(false, null);

    private static readonly Regex Guid = new("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$");

    private static readonly string[] Types =
    [
        "microsoft.network/virtualnetworks", "microsoft.network/routetables", "microsoft.network/networksecuritygroups",
        "microsoft.network/azurefirewalls", "microsoft.network/firewallpolicies", "microsoft.network/ipgroups",
        "microsoft.network/virtualnetworkgateways", "microsoft.network/localnetworkgateways", "microsoft.network/connections",
        "microsoft.network/expressroutecircuits", "microsoft.network/natgateways", "microsoft.network/publicipaddresses",
        "microsoft.network/networkinterfaces", "microsoft.network/loadbalancers", "microsoft.network/virtualhubs", "microsoft.network/applicationgateways",
        "microsoft.network/privatednszones", "microsoft.network/privatednszones/virtualnetworklinks",
        "microsoft.network/dnsresolvers", "microsoft.network/dnsforwardingrulesets", "microsoft.network/networkwatchers/flowlogs",
        "microsoft.compute/virtualmachines", "microsoft.compute/virtualmachinescalesets", "microsoft.network/applicationgatewaywebapplicationfirewallpolicies",
    ];

    /// <summary>The Resource Graph query a scan runs. The offline collection script runs the same one.</summary>
    public static string GraphQuery =>
        $"resources | where type in~ ({string.Join(",", Types.Concat(Mappers.PaasTypes).Concat(Mappers.EntryTypes).Select(t => $"'{t}'"))}) " +
        // VMs: keep only the image and marketplace plan (no OS profile, extensions or disks).
        "| extend properties = iff(type =~ 'microsoft.compute/virtualmachines', pack('imageReference', properties.storageProfile.imageReference, 'plan', plan), " +
        // Scale sets: only the network profile (subnet, NSG and application security groups of the instances).
        "iff(type =~ 'microsoft.compute/virtualmachinescalesets', pack('networkProfile', properties.virtualMachineProfile.networkProfile), properties)) " +
        // identity: only VMs, web apps and container apps use it (their managed identities' object ids).
        "| project id, name, type, location, subscriptionId, sku, identity, properties " +
        // The scanned subscriptions themselves, for the management groups above them (policy notScopes at a management group).
        "| union (resourcecontainers | where type =~ 'microsoft.resources/subscriptions' " +
        "| project id, name, type, location, subscriptionId, sku, identity, properties = pack('managementGroupAncestorsChain', properties.managementGroupAncestorsChain)) " +
        "| order by id asc";

    /// <summary>How many subscriptions make a tenant big enough to read Defender for Cloud through Resource Graph.</summary>
    public const int DefenderGraphFromDefault = 20;

    /// <summary>
    /// Defender for Cloud's open recommendations on Azure resources, from Resource Graph's securityresources table: one
    /// query (1,000 rows a page) for every subscription, kept to the four columns the scan uses. The offline script runs the same one.
    /// </summary>
    public const string DefenderGraphQuery =
        "securityresources | where type =~ 'microsoft.security/assessments' " +
        "| where tostring(properties.status.code) =~ 'Unhealthy' " +
        "| extend source = tostring(properties.resourceDetails.Source) | where isempty(source) or source =~ 'Azure' " +
        "| project id, subscriptionId, resourceId = coalesce(tostring(properties.resourceDetails.Id), tostring(properties.resourceDetails.id), tostring(properties.resourceDetails.ResourceId)), " +
        "displayName = coalesce(tostring(properties.displayName), tostring(properties.metadata.displayName)), severity = tostring(properties.metadata.severity) " +
        "| order by id asc";

    private void Report(string s) => progress?.Report(s);

    /// <summary>Lists tenants and subscriptions for the picker. Never called in single-subscription mode.</summary>
    public async Task<List<SubscriptionChoice>> ListSubscriptionsAsync(CancellationToken ct = default)
    {
        var result = new List<SubscriptionChoice>();
        var tenants = await arm.GetAllAsync($"/tenants?api-version={ApiVersions.Resources}", ct: ct);
        foreach (var t in tenants)
        {
            var tid = t.GetProperty("tenantId").GetString()!;
            try
            {
                foreach (var s in await arm.GetAllAsync($"/subscriptions?api-version={ApiVersions.Resources}", tid, ct))
                    result.Add(new(s.GetProperty("subscriptionId").GetString()!, s.GetProperty("displayName").GetString() ?? "",
                        s.TryGetProperty("tenantId", out var st) ? st.GetString() ?? tid : tid, s.TryGetProperty("state", out var state) ? state.GetString() ?? "" : "", tid));
            }
            catch (Exception ex) when (ex is ArmException or Azure.Identity.AuthenticationFailedException)
            {
                Report($"Skipped tenant {tid}: {ex.Message}");
            }
        }
        // A subscription seen both directly and through Lighthouse is read directly.
        return result.OrderBy(s => s.IsLighthouse).DistinctBy(s => s.Id).OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// Runs a scan. When it stops for a reason a new sign-in can fix (expired token, MFA prompt, dropped connection),
    /// it throws <see cref="ScanInterruptedException"/> with a checkpoint; pass that back as <paramref name="resume"/>
    /// to carry on without reading again what was already read.
    /// </summary>
    public async Task<Snapshot> ScanAsync(ScanOptions o, CancellationToken ct = default, ScanCheckpoint? resume = null)
    {
        var key = ScanCheckpoint.KeyFor(o);
        if (resume is not null && resume.OptionsKey != key)
            throw new ArgumentException("This checkpoint belongs to a scan with other subscriptions or options, so resuming it would mix two scans. "
                + $"({ScanCheckpoint.DescribeMismatch(resume.OptionsKey, key)}.) Run the original command again with --resume, or start a new scan without it.");
        var cp = resume ?? new ScanCheckpoint { OptionsKey = key };
        if (resume is not null) Report($"Resuming: {cp.Describe()}");
        _steps = new ScanProgressTracker(o.IncludeEffectiveState, steps);
        try
        {
            await RunStagesAsync(o, cp, ct);
        }
        catch (Exception ex) when (ScanCheckpoint.IsResumable(ex, ct))
        {
            throw new ScanInterruptedException(cp, ex);
        }

        var snap = cp.Partial;
        var inv = snap.Inventory;
        snap.Meta.ScannedBy = arm.LastUser ?? snap.Meta.ScannedBy;
        snap.Meta.TakenAt = DateTimeOffset.UtcNow;
        if (resume is not null) snap.Meta.Warnings.Add($"This scan was resumed after a new sign-in; it started at {cp.StartedAt:dd MMM yyyy HH:mm} UTC.");
        Report("Classifying paths");
        _steps.Report(ScanStage.Analysis, $"{inv.VirtualNetworks.Count} VNets, {inv.VirtualNetworks.Sum(v => v.Subnets.Count)} subnets");
        Analyzer.Analyze(snap);
        var done = $"Done: {inv.VirtualNetworks.Count} VNets, {inv.VirtualNetworks.Sum(v => v.Subnets.Count)} subnets, {snap.Findings.Count} findings";
        Report(done);
        _steps.Report(ScanStage.Done, done);
        return snap;
    }

    private async Task RunStagesAsync(ScanOptions o, ScanCheckpoint cp, CancellationToken ct)
    {
        var snap = cp.Partial;
        snap.Meta.ApiVersions = ApiVersions.All;
        snap.Meta.AuthMethod = o.AuthDescription;
        snap.Meta.EffectiveStateRequested = o.IncludeEffectiveState;
        snap.Meta.Scope.FollowedReferences = o.FollowReferences;
        var inv = snap.Inventory;

        // 1. Scope
        _steps.Report(ScanStage.Scope, o.SingleSubscription is { Length: > 0 } ? "Reading the subscription" : "Listing tenants and subscriptions");
        if (cp.IsDone("scope")) { }
        else if (o.SingleSubscription is { Length: > 0 } single)
        {
            var sub = await ResolveSingleAsync(single, o.TenantId, ct);
            inv.Subscriptions.Add(sub);
            snap.Meta.Scope.SingleSubscriptionId = sub.Id;
            snap.Meta.Scope.SingleSubscriptionName = sub.Name;
        }
        else
        {
            Report("Listing tenants and subscriptions");
            var all = await ListSubscriptionsAsync(ct);
            var chosen = o.SubscriptionIds.Count == 0 ? all
                : all.Where(s => o.SubscriptionIds.Contains(s.Id, StringComparer.OrdinalIgnoreCase)).ToList();
            inv.Subscriptions.AddRange(chosen.Select(s => new SubscriptionInfo
            {
                Id = s.Id, Name = s.Name, TenantId = s.TenantId,
                Access = s.IsLighthouse ? SubscriptionAccess.Lighthouse : SubscriptionAccess.Home,
                AccessTenantId = s.IsLighthouse ? s.ListedVia : null,
            }));
            if (inv.Subscriptions.Count == 0)
                snap.Meta.Warnings.Add("No subscriptions are visible. If your Reader role is PIM-eligible, activate it and scan again.");
        }
        snap.Meta.Scope.SubscriptionIds = inv.Subscriptions.Select(s => s.Id).ToList();
        snap.Meta.TenantIds = inv.Subscriptions.Select(s => s.TenantId).Where(t => t.Length > 0).Distinct().ToList();
        cp.MarkDone("scope");

        // 2. Coverage per subscription (R-RBAC-1)
        var unchecked_ = inv.Subscriptions.Where(s => s.Coverage == Coverage.Unknown).ToList();
        for (int i = 0; i < unchecked_.Count; i++)
        {
            var s = unchecked_[i];
            Report($"Checking permissions on {s.Name}");
            _steps.Report(ScanStage.Permissions, s.Name, i, unchecked_.Count);
            s.Coverage = await CoverageAsync(s, ct);
        }

        // 3. Inventory via Resource Graph, per tenant
        // Guests are known once a token for their tenant has been used (the coverage checks above).
        foreach (var s in inv.Subscriptions.Where(s => s.Access == SubscriptionAccess.Home && arm.IsGuestIn(s.TenantId) == true))
            s.Access = SubscriptionAccess.Guest;

        var tenantGroups = inv.Subscriptions.Where(s => s.Coverage != Coverage.None).GroupBy(s => s.TokenTenantId).ToList();
        for (int g = 0; g < tenantGroups.Count; g++)
        {
            var tenantGroup = tenantGroups[g];
            // Rows are mapped only once a tenant's query has finished, so a stopped query leaves nothing half-read.
            if (cp.IsDone($"graph:{tenantGroup.Key}")) continue;
            var ids = tenantGroup.Select(s => s.Id).ToList();
            Report($"Reading network resources from Resource Graph ({ids.Count} subscription{(ids.Count == 1 ? "" : "s")})");
            _steps.Report(ScanStage.Inventory, tenantGroups.Count == 1
                ? $"Resource Graph, {ids.Count} subscription{(ids.Count == 1 ? "" : "s")}"
                : $"Resource Graph, tenant {g + 1} of {tenantGroups.Count}", g, tenantGroups.Count);
            var links = new List<JsonElement>();
            foreach (var row in await QueryGraphAsync(ids, tenantGroup.Key, ct))
                MapRow(inv, row, links);
            AttachDnsLinks(inv, links);
            cp.MarkDone($"graph:{tenantGroup.Key}");
        }
        inv.PaasRead = true;
        inv.EntryPointsRead = true;
        inv.FlowLogsRead = true;

        // 4. ARM detail: firewall policy rule collection groups, hub connections
        var tenantOf = inv.Subscriptions.ToDictionary(s => s.Id, s => (string?)s.TokenTenantId, StringComparer.OrdinalIgnoreCase);
        string? TenantFor(string id) => tenantOf.GetValueOrDefault(ResourceIds.SubscriptionOf(id)) ?? o.TenantId;

        var paasRules = inv.PaasServices.Where(NeedsRuleRead).ToList();
        var sites = inv.WebApps.Where(w => NeedsSiteConfig(w, inv)).ToList();
        var frontDoors = inv.FrontDoors.Where(f => !f.Classic).ToList();
        int detailTotal = inv.FirewallPolicies.Count + inv.VirtualHubs.Count + paasRules.Count + sites.Count + frontDoors.Count
                          + inv.DnsResolvers.Count + inv.DnsRulesets.Count, detailDone = 0;
        _steps.Report(ScanStage.Details, detailTotal == 0 ? "None in scope" : "", 0, detailTotal);
        foreach (var pol in inv.FirewallPolicies.Where(p => !cp.IsDone($"policy:{p.Id}")))
        {
            Report($"Reading rules of firewall policy {pol.Name}");
            _steps.Report(ScanStage.Details, $"Firewall policy {pol.Name}", detailDone++, detailTotal);
            await ReadRuleGroupsAsync(pol, TenantFor(pol.Id), snap, ct);
            cp.MarkDone($"policy:{pol.Id}");
        }
        foreach (var hub in inv.VirtualHubs.Where(h => !cp.IsDone($"hub:{h.Id}")))
        {
            _steps.Report(ScanStage.Details, $"{(hub.IsRouteServer ? "Route Server" : "Virtual hub")} {hub.Name}", detailDone++, detailTotal);
            hub.ConnectedVnetIds.Clear();
            if (hub.IsRouteServer)
            {
                // A Route Server has no hub connections or routing intent: read its BGP peers (the NVAs that inject routes).
                try { hub.BgpPeers = Mappers.BgpPeers(await arm.GetAllAsync(BgpConnectionsPath(hub.Id), TenantFor(hub.Id), ct)); }
                catch (ArmException ex) when (!ex.IsUnauthorized) { snap.Meta.Warnings.Add($"Route Server {hub.Name}: {ex.Message}"); }
                cp.MarkDone($"hub:{hub.Id}");
                continue;
            }
            try
            {
                foreach (var c in await arm.GetAllAsync($"{hub.Id}/hubVirtualNetworkConnections?api-version={ApiVersions.Network}", TenantFor(hub.Id), ct))
                    if (c.TryGetProperty("properties", out var cprops) && cprops.TryGetProperty("remoteVirtualNetwork", out var rv))
                        hub.ConnectedVnetIds.Add(rv.GetProperty("id").GetString()!);
                foreach (var ri in await arm.GetAllAsync($"{hub.Id}/routingIntent?api-version={ApiVersions.Network}", TenantFor(hub.Id), ct))
                    foreach (var pol in ri.GetProperty("properties").GetProperty("routingPolicies").EnumerateArray())
                    {
                        var dest = string.Join(",", pol.GetProperty("destinations").EnumerateArray().Select(d => d.GetString()));
                        hub.RoutingIntentInternet |= dest.Contains("Internet", StringComparison.OrdinalIgnoreCase);
                        hub.RoutingIntentPrivate |= dest.Contains("PrivateTraffic", StringComparison.OrdinalIgnoreCase);
                    }
            }
            catch (ArmException ex) when (!ex.IsUnauthorized) { snap.Meta.Warnings.Add($"Virtual hub {hub.Name}: {ex.Message}"); }
            cp.MarkDone($"hub:{hub.Id}");
        }

        var paasFailed = new List<string>();
        foreach (var svc in paasRules)
        {
            if (cp.IsDone($"paas:{svc.Id}")) continue;
            _steps.Report(ScanStage.Details, $"Firewall rules of {svc.Name}", detailDone++, detailTotal);
            try
            {
                if (Mappers.SqlStyleRules(svc.Type))
                    Mappers.ApplySqlFirewallRules(svc, await arm.GetAllAsync(PaasRulesPath(svc), TenantFor(svc.Id), ct));
                else
                {
                    using var doc = await arm.GetAsync(PaasRulesPath(svc), TenantFor(svc.Id), ct);
                    Mappers.ApplyNamespaceRules(svc, doc.RootElement);
                }
            }
            catch (ArmException ex) when (!ex.IsUnauthorized) { paasFailed.Add(svc.Name); }
            cp.MarkDone($"paas:{svc.Id}");
        }
        if (paasFailed.Count > 0)
            snap.Meta.Warnings.Add($"The firewall rules of {paasFailed.Count} PaaS resource{(paasFailed.Count == 1 ? "" : "s")} couldn't be read ({string.Join(", ", paasFailed.Take(3))}{(paasFailed.Count > 3 ? ", …" : "")}), so their public endpoints show as not checked.");

        var entryFailed = new List<string>();
        foreach (var site in sites)
        {
            if (cp.IsDone($"site:{site.Id}")) continue;
            _steps.Report(ScanStage.Details, $"Access restrictions of {site.Name}", detailDone++, detailTotal);
            try
            {
                using var doc = await arm.GetAsync(SiteConfigPath(site), TenantFor(site.Id), ct);
                Mappers.ApplySiteConfig(site, doc.RootElement);
            }
            catch (ArmException ex) when (!ex.IsUnauthorized) { entryFailed.Add(site.Name); }
            cp.MarkDone($"site:{site.Id}");
        }
        foreach (var fd in frontDoors)
        {
            if (cp.IsDone($"afd:{fd.Id}")) continue;
            _steps.Report(ScanStage.Details, $"Front Door {fd.Name}", detailDone++, detailTotal);
            try
            {
                var tenant = TenantFor(fd.Id);
                var endpoints = await arm.GetAllAsync(FrontDoorPath(fd, "afdEndpoints"), tenant, ct);
                // With routes, security policies are read at the version that says route and profile scope.
                var policies = await arm.GetAllAsync(FrontDoorPath(fd, "securityPolicies", o.ReadFrontDoorRoutes ? ApiVersions.CdnRoutes : ApiVersions.Cdn), tenant, ct);
                var origins = new List<JsonElement>();
                var originsByGroup = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                foreach (var og in await arm.GetAllAsync(FrontDoorPath(fd, "originGroups"), tenant, ct))
                {
                    var ogId = og.GetProperty("id").GetString()!;
                    var list = await arm.GetAllAsync($"{ogId}/origins?api-version={ApiVersions.Cdn}", tenant, ct);
                    origins.AddRange(list);
                    originsByGroup[ogId] = list.Select(x => x.TryGetProperty("properties", out var op) && op.TryGetProperty("hostName", out var h) ? h.GetString() ?? "" : "")
                        .Where(h => h.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                }
                Mappers.ApplyFrontDoorDetail(fd, endpoints, policies, origins);
                if (o.ReadFrontDoorRoutes)
                {
                    var customDomains = await arm.GetAllAsync(FrontDoorPath(fd, "customDomains", ApiVersions.CdnRoutes), tenant, ct);
                    var routes = new Dictionary<string, List<JsonElement>>(StringComparer.OrdinalIgnoreCase);
                    foreach (var ep in endpoints)
                        if (ep.TryGetProperty("id", out var epId) && epId.GetString() is { Length: > 0 } eid)
                            routes[eid] = await arm.GetAllAsync(FrontDoorRoutesPath(eid), tenant, ct);
                    Mappers.ApplyFrontDoorRoutes(fd, endpoints, routes, customDomains, policies, originsByGroup);
                }
            }
            catch (ArmException ex) when (!ex.IsUnauthorized) { entryFailed.Add(fd.Name); }
            cp.MarkDone($"afd:{fd.Id}");
        }
        // DNS Private Resolver: inbound endpoint IPs, and each ruleset's rules and linked VNets.
        var dnsFailed = new List<string>();
        foreach (var res in inv.DnsResolvers)
        {
            if (cp.IsDone($"dnsr:{res.Id}")) continue;
            _steps.Report(ScanStage.Details, $"DNS resolver {res.Name}", detailDone++, detailTotal);
            try { Mappers.ApplyInboundEndpoints(res, await arm.GetAllAsync(DnsChildPath(res.Id, "inboundEndpoints"), TenantFor(res.Id), ct)); }
            catch (ArmException ex) when (!ex.IsUnauthorized) { dnsFailed.Add(res.Name); }
            cp.MarkDone($"dnsr:{res.Id}");
        }
        foreach (var rs in inv.DnsRulesets)
        {
            if (cp.IsDone($"dnsrs:{rs.Id}")) continue;
            _steps.Report(ScanStage.Details, $"DNS forwarding ruleset {rs.Name}", detailDone++, detailTotal);
            try
            {
                var rules = await arm.GetAllAsync(DnsChildPath(rs.Id, "forwardingRules"), TenantFor(rs.Id), ct);
                var links = await arm.GetAllAsync(DnsChildPath(rs.Id, "virtualNetworkLinks"), TenantFor(rs.Id), ct);
                Mappers.ApplyRulesetDetail(rs, rules, links);
            }
            catch (ArmException ex) when (!ex.IsUnauthorized) { dnsFailed.Add(rs.Name); }
            cp.MarkDone($"dnsrs:{rs.Id}");
        }
        if (dnsFailed.Count > 0)
            snap.Meta.Warnings.Add($"{dnsFailed.Count} DNS resolver{(dnsFailed.Count == 1 ? "" : "s")} or forwarding ruleset{(dnsFailed.Count == 1 ? "" : "s")} couldn't be read ({string.Join(", ", dnsFailed.Take(3))}{(dnsFailed.Count > 3 ? ", …" : "")}), so their forwarding isn't shown.");

        if (entryFailed.Count > 0)
            snap.Meta.Warnings.Add($"The access settings of {entryFailed.Count} web app{(entryFailed.Count == 1 ? "" : "s")} or Front Door profile{(entryFailed.Count == 1 ? "" : "s")} couldn't be read ({string.Join(", ", entryFailed.Take(3))}{(entryFailed.Count > 3 ? ", …" : "")}), so they show as not checked.");

        // Azure Policy: what evaluates the network resources of each subscription (G19).
        var policyFailed = new List<string>();
        var policySets = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);   // initiative id -> definition, shared across subscriptions
        foreach (var sub in inv.Subscriptions.Where(s => !cp.IsDone($"pol:{s.Id}")))
        {
            try
            {
                using var summary = await arm.PostAsync(PolicySummaryPath(sub.Id), new Dictionary<string, object?>(), TenantFor($"/subscriptions/{sub.Id}"), ct);
                var assignments = await arm.GetAllAsync(PolicyAssignmentsPath(sub.Id), TenantFor($"/subscriptions/{sub.Id}"), ct);
                // Initiatives: their member definitions say which guardrails they back, even when nothing is non-compliant.
                foreach (var setId in Mappers.PolicySetIds(assignments).Where(s => !policySets.ContainsKey(s)))
                {
                    // The initiative an assignment on this subscription points at: its definition is part of what applies here,
                    // even in single-subscription mode where it sits at a management group or the tenant.
                    arm.Scope.AllowResource(setId);
                    try { using var set = await arm.GetAsync(PolicySetPath(setId), TenantFor($"/subscriptions/{sub.Id}"), ct); policySets[setId] = set.RootElement.Clone(); }
                    catch (ArmException) { policySets[setId] = default; }
                }
                inv.PolicyRules.RemoveAll(r => r.SubscriptionId.Equals(sub.Id, StringComparison.OrdinalIgnoreCase));
                inv.PolicyRules.AddRange(Mappers.PolicyRules(sub.Id, summary.RootElement, assignments, policySets, sub.ManagementGroups));
            }
            catch (ArmException) { policyFailed.Add(sub.Name.Length > 0 ? sub.Name : sub.Id); }
            cp.MarkDone($"pol:{sub.Id}");
        }
        inv.PoliciesRead = policyFailed.Count < inv.Subscriptions.Count;
        if (policyFailed.Count > 0)
            snap.Meta.Warnings.Add($"Azure Policy couldn't be read in {policyFailed.Count} subscription{(policyFailed.Count == 1 ? "" : "s")} ({string.Join(", ", policyFailed.Take(3))}{(policyFailed.Count > 3 ? ", …" : "")}), so guardrails there don't say whether a policy enforces them.");

        // Defender for Cloud: open recommendations, to show next to exposure (G20). A big tenant asks Resource Graph once
        // instead of listing every subscription's assessments; if that query fails, it falls back to the per-subscription lists.
        var defenderFailed = new List<string>();
        var defenderSubs = inv.Subscriptions.Where(s => !cp.IsDone($"mdc:{s.Id}")).ToList();
        if (inv.Subscriptions.Count >= o.DefenderGraphFrom && defenderSubs.Count > 0)
        {
            Report($"Reading Defender for Cloud recommendations from Resource Graph ({defenderSubs.Count} subscriptions)");
            foreach (var tenantGroup in defenderSubs.GroupBy(s => s.TokenTenantId).ToList())
            {
                try
                {
                    var ids = tenantGroup.Select(s => s.Id).ToList();
                    var rows = await QueryGraphAsync(ids, tenantGroup.Key, DefenderGraphQuery, "Defender recommendations", ct);
                    var done = ids.ToHashSet(StringComparer.OrdinalIgnoreCase);
                    inv.DefenderRecommendations.RemoveAll(r => done.Contains(ResourceIds.SubscriptionOf(r.ResourceId)));
                    inv.DefenderRecommendations.AddRange(Mappers.DefenderRecommendationsFromGraph(rows));
                    foreach (var id in ids) cp.MarkDone($"mdc:{id}");
                    defenderSubs.RemoveAll(s => done.Contains(s.Id));
                }
                catch (ArmException ex) { Report($"Resource Graph couldn't list Defender for Cloud recommendations ({ex.Message}); reading them per subscription."); }
            }
        }
        foreach (var sub in defenderSubs)
        {
            try
            {
                var assessments = await arm.GetAllAsync(DefenderAssessmentsPath(sub.Id), TenantFor($"/subscriptions/{sub.Id}"), ct);
                inv.DefenderRecommendations.RemoveAll(r => ResourceIds.SubscriptionOf(r.ResourceId).Equals(sub.Id, StringComparison.OrdinalIgnoreCase));
                inv.DefenderRecommendations.AddRange(Mappers.DefenderRecommendations(assessments));
            }
            catch (ArmException) { defenderFailed.Add(sub.Name.Length > 0 ? sub.Name : sub.Id); }
            cp.MarkDone($"mdc:{sub.Id}");
        }
        inv.DefenderRead = defenderFailed.Count < inv.Subscriptions.Count;
        if (defenderFailed.Count > 0)
            snap.Meta.Warnings.Add($"Defender for Cloud recommendations couldn't be read in {defenderFailed.Count} subscription{(defenderFailed.Count == 1 ? "" : "s")} ({string.Join(", ", defenderFailed.Take(3))}{(defenderFailed.Count > 3 ? ", …" : "")}), so exposure there doesn't list them.");

        // 5. Out-of-scope references (R-SUB-4, R-SUB-5). Following skips references it already followed.
        _steps.Report(ScanStage.References, o.FollowReferences ? "Following references by ID" : "");
        if (!cp.IsDone("references"))
        {
            CollectExternalReferences(inv);
            if (o.FollowReferences) await FollowReferencesAsync(snap, TenantFor, ct);
            cp.MarkDone("references");
        }

        // 6. Opt-in effective state (R-RBAC-2: on 403, fall back to computed routes)
        if (o.IncludeEffectiveState) await ReadEffectiveStateAsync(snap, cp, TenantFor, o.ReadAdminRules, ct);
        snap.Meta.ScannedBy = arm.LastUser ?? snap.Meta.ScannedBy;
    }

    /// <summary>A Route Server's BGP peers. The offline script reads the same path.</summary>
    public static string BgpConnectionsPath(string hubId) => $"{hubId}/bgpConnections?api-version={ApiVersions.Network}";

    /// <summary>The routes a Route Server learned from one peer (a read-only POST, long-running).</summary>
    public static string PeerLearnedRoutesPath(string bgpConnectionId) => $"{bgpConnectionId}/learnedRoutes?api-version={ApiVersions.Network}";

    /// <summary>A DNS resolver's or ruleset's child list (inboundEndpoints, forwardingRules, virtualNetworkLinks). The offline script reads the same paths.</summary>
    public static string DnsChildPath(string id, string child) => $"{id}/{child}?api-version={ApiVersions.Dns}";

    /// <summary>PaaS resources whose public endpoint is on and whose firewall rules are a separate read.</summary>
    public static bool NeedsRuleRead(PaasService s) =>
        Mappers.HasSeparateRules(s.Type) && !s.VnetInjected && !s.PublicNetworkAccess.Equals("Disabled", StringComparison.OrdinalIgnoreCase)
        && !s.PublicNetworkAccess.Equals("SecuredByPerimeter", StringComparison.OrdinalIgnoreCase);

    /// <summary>The ARM path of a PaaS resource's firewall rules. The offline script reads the same paths.</summary>
    public static string PaasRulesPath(PaasService s) => s.Type switch
    {
        "microsoft.sql/servers" => $"{s.Id}/firewallRules?api-version={ApiVersions.Sql}",
        "microsoft.dbforpostgresql/flexibleservers" => $"{s.Id}/firewallRules?api-version={ApiVersions.PostgreSql}",
        "microsoft.dbformysql/flexibleservers" => $"{s.Id}/firewallRules?api-version={ApiVersions.MySql}",
        _ => $"{s.Id}/networkRuleSets/default?api-version={ApiVersions.Messaging}",
    };

    /// <summary>App Service sites whose public endpoint is on and whose access restrictions weren't in the Resource Graph row.</summary>
    public static bool NeedsSiteConfig(WebEntry w, Inventory inv) =>
        !w.IsContainerApp && !w.RulesRead && !w.PublicNetworkAccess.Equals("Disabled", StringComparison.OrdinalIgnoreCase)
        && Analysis.EntryExposure.PrivateByPlatform(w, inv) is null;

    /// <summary>Network resource types whose policy compliance the scan reads.</summary>
    public static readonly string[] PolicyResourceTypes =
    [
        "Microsoft.Network/virtualNetworks", "Microsoft.Network/virtualNetworks/subnets", "Microsoft.Network/networkSecurityGroups",
        "Microsoft.Network/networkSecurityGroups/securityRules", "Microsoft.Network/networkInterfaces", "Microsoft.Network/publicIPAddresses",
        "Microsoft.Network/routeTables", "Microsoft.Network/privateDnsZones", "Microsoft.Network/privateEndpoints",
    ];

    /// <summary>The latest policy compliance summary of a subscription, limited to network resources.</summary>
    public static string PolicySummaryPath(string subscriptionId) =>
        $"/subscriptions/{subscriptionId}/providers/Microsoft.PolicyInsights/policyStates/latest/summarize?api-version={ApiVersions.PolicyInsights}"
        // Escaped here, so the app and the az CLI script send (and record) the same URL.
        + "&$filter=" + Uri.EscapeDataString(string.Join(" or ", PolicyResourceTypes.Select(t => $"resourceType eq '{t}'")));

    /// <summary>An initiative (policy set) definition, for its member definitions. The offline script reads the same path.</summary>
    public static string PolicySetPath(string setId) => $"{setId}?api-version={ApiVersions.Policy}";

    /// <summary>Defender for Cloud assessments in a subscription, with their metadata (severity).</summary>
    public static string DefenderAssessmentsPath(string subscriptionId) =>
        $"/subscriptions/{subscriptionId}/providers/Microsoft.Security/assessments?api-version={ApiVersions.Security}&$expand=metadata";

    /// <summary>The policy assignments that apply to a subscription, including those inherited from management groups.</summary>
    public static string PolicyAssignmentsPath(string subscriptionId) =>
        $"/subscriptions/{subscriptionId}/providers/Microsoft.Authorization/policyAssignments?api-version={ApiVersions.Policy}&$filter=atScope()";

    /// <summary>A site's config/web: its access restrictions. (App settings and connection strings are other pages, which the guard refuses.)</summary>
    public static string SiteConfigPath(WebEntry w) => $"{w.Id}/config/web?api-version={ApiVersions.Web}";

    public static string FrontDoorPath(FrontDoorProfile fd, string child, string apiVersion = ApiVersions.Cdn) => $"{fd.Id}/{child}?api-version={apiVersion}";

    /// <summary>A Front Door endpoint's routes. The offline script reads the same path.</summary>
    public static string FrontDoorRoutesPath(string endpointId) => $"{endpointId}/routes?api-version={ApiVersions.CdnRoutes}";

    private async Task<SubscriptionInfo> ResolveSingleAsync(string single, string? tenantId, CancellationToken ct)
    {
        if (Guid.IsMatch(single))
        {
            using var doc = await arm.GetAsync($"/subscriptions/{single}?api-version={ApiVersions.Resources}", tenantId, ct);
            var r = doc.RootElement;
            var info = new SubscriptionInfo
            {
                Id = single.ToLowerInvariant(),
                Name = r.TryGetProperty("displayName", out var n) ? n.GetString() ?? single : single,
                TenantId = r.TryGetProperty("tenantId", out var t) ? t.GetString() ?? tenantId ?? "" : tenantId ?? "",
            };
            // Read through a sign-in to a tenant the subscription is delegated to: Azure Lighthouse.
            var via = arm.TokenTenant(tenantId);
            var managedBy = r.TryGetProperty("managedByTenants", out var mb) && mb.ValueKind == JsonValueKind.Array
                ? mb.EnumerateArray().Select(x => x.TryGetProperty("tenantId", out var id) ? id.GetString() : null).OfType<string>().ToList() : [];
            if (via is not null && info.TenantId.Length > 0 && !via.Equals(info.TenantId, StringComparison.OrdinalIgnoreCase)
                && managedBy.Contains(via, StringComparer.OrdinalIgnoreCase))
                (info.Access, info.AccessTenantId) = (SubscriptionAccess.Lighthouse, via);
            return info;
        }
        throw new ArgumentException(
            $"\"{single}\" is not a subscription id. Single-subscription mode needs the subscription GUID so that no other subscription is listed. " +
            "Find it with: az account show --subscription \"" + single + "\" --query id -o tsv");
    }

    private async Task<Coverage> CoverageAsync(SubscriptionInfo s, CancellationToken ct)
    {
        try
        {
            var perms = await arm.GetAllAsync($"/subscriptions/{s.Id}/providers/Microsoft.Authorization/permissions?api-version={ApiVersions.Authorization}", s.TokenTenantId, ct);
            var actions = perms.SelectMany(p => p.TryGetProperty("actions", out var a) ? a.EnumerateArray().Select(x => x.GetString() ?? "") : []).ToList();
            var notActions = perms.SelectMany(p => p.TryGetProperty("notActions", out var a) ? a.EnumerateArray().Select(x => x.GetString() ?? "") : []).ToList();
            bool Has(string action) => actions.Any(a => Wildcard(a, action)) && !notActions.Any(a => Wildcard(a, action));
            if (!Has("Microsoft.Network/virtualNetworks/read")) return Coverage.None;
            return Has("Microsoft.Network/networkInterfaces/effectiveRouteTable/action") ? Coverage.Full : Coverage.ReadOnly;
        }
        catch (ArmException ex) when (ex.IsForbidden)
        {
            return Coverage.ReadOnly; // reading permissions itself can be denied; assume read and let calls tell us
        }
    }

    private static bool Wildcard(string pattern, string action) =>
        Regex.IsMatch(action, "^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$", RegexOptions.IgnoreCase);

    /// <summary>
    /// Re-reads resources straight from ARM (R-API-3), for when Resource Graph lags behind a change. Each one
    /// replaces its copy in the snapshot, a 404 removes it, and the snapshot is analysed again. Read-only: GET only.
    /// </summary>
    public async Task<List<string>> RefreshAsync(Snapshot snap, IEnumerable<string> resourceIds, CancellationToken ct = default)
    {
        var inv = snap.Inventory;
        var notes = new List<string>();
        foreach (var id in resourceIds.Where(x => x.StartsWith('/')).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var name = ResourceIds.NameOf(id);
            Report($"Refreshing {name} from ARM");
            var tenant = inv.Subscriptions.FirstOrDefault(s => s.Id.Equals(ResourceIds.SubscriptionOf(id), StringComparison.OrdinalIgnoreCase))?.TokenTenantId;
            try
            {
                using var doc = await arm.GetAsync($"{id}?api-version={ApiVersions.Network}", tenant, ct);
                var row = doc.RootElement.Clone();
                var type = row.TryGetProperty("type", out var t) ? t.GetString() ?? "" : "";
                if (!Types.Contains(type.ToLowerInvariant()) || type.EndsWith("/virtualnetworklinks", StringComparison.OrdinalIgnoreCase))
                {
                    notes.Add($"{name}: this kind of resource can't be refreshed on its own.");
                    continue;
                }
                // Details read by separate calls in a full scan (DNS links, hub connections and routing intent) carry over.
                var oldZone = inv.PrivateDnsZones.FirstOrDefault(z => z.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
                var oldHub = inv.VirtualHubs.FirstOrDefault(h => h.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
                RemoveById(inv, id);
                MapRow(inv, row, []);
                if (oldZone is not null && inv.PrivateDnsZones.FirstOrDefault(z => z.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) is { } zone)
                    zone.LinkedVnetIds = oldZone.LinkedVnetIds;
                if (oldHub is not null && inv.VirtualHubs.FirstOrDefault(h => h.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) is { } hub)
                    (hub.ConnectedVnetIds, hub.RoutingIntentInternet, hub.RoutingIntentPrivate) = (oldHub.ConnectedVnetIds, oldHub.RoutingIntentInternet, oldHub.RoutingIntentPrivate);
                if (inv.FirewallPolicies.FirstOrDefault(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) is { } pol)
                    await ReadRuleGroupsAsync(pol, tenant, snap, ct);
                snap.Meta.Refreshed[id] = DateTimeOffset.UtcNow;
                notes.Add($"{name}: refreshed.");
            }
            catch (ArmException ex) when (ex.Status == System.Net.HttpStatusCode.NotFound)
            {
                RemoveById(inv, id);
                snap.Meta.Refreshed[id] = DateTimeOffset.UtcNow;
                notes.Add($"{name}: no longer exists, removed from the snapshot.");
            }
            catch (ArmException ex) when (ex.IsForbidden) { notes.Add($"{name}: no read access."); }
            catch (ScopeViolationException) { notes.Add($"{name}: outside this scan's single subscription, not refreshed."); }
        }
        CollectExternalReferences(inv);
        Analyzer.Analyze(snap);
        return notes;
    }

    /// <summary>The resources a subnet's paths depend on: its VNet (subnets and peerings), NSG, route table, NAT gateway, and appliances in it.</summary>
    public static List<string> ResourcesForSubnet(Inventory inv, string subnetId)
    {
        var ids = new List<string> { ResourceIds.Parent(subnetId, 2) };
        var sn = inv.VirtualNetworks.SelectMany(v => v.Subnets).FirstOrDefault(s => s.Id.Equals(subnetId, StringComparison.OrdinalIgnoreCase));
        if (sn is not null) ids.AddRange(new[] { sn.NetworkSecurityGroupId, sn.RouteTableId, sn.NatGatewayId }.OfType<string>());
        bool In(string? s) => string.Equals(s, subnetId, StringComparison.OrdinalIgnoreCase);
        ids.AddRange(inv.Firewalls.Where(f => In(f.SubnetId)).Select(f => f.Id));
        ids.AddRange(inv.Gateways.Where(g => In(g.SubnetId)).Select(g => g.Id));
        ids.AddRange(inv.ApplicationGateways.Where(a => In(a.SubnetId)).Select(a => a.Id));
        var inside = inv.ApplicationGateways.Where(a => In(a.SubnetId)).SelectMany(a => a.OverridePolicyIds.Append(a.FirewallPolicyId)).OfType<string>().ToList();
        ids.AddRange(inv.AppGatewayWafPolicies.Where(p => inside.Contains(p.Id, StringComparer.OrdinalIgnoreCase)).Select(p => p.Id));
        return ids.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void RemoveById(Inventory inv, string id)
    {
        bool Match(ArmResource r) => r.Id.Equals(id, StringComparison.OrdinalIgnoreCase);
        inv.VirtualNetworks.RemoveAll(Match); inv.RouteTables.RemoveAll(Match); inv.NetworkSecurityGroups.RemoveAll(Match);
        inv.Firewalls.RemoveAll(Match); inv.FirewallPolicies.RemoveAll(Match); inv.IpGroups.RemoveAll(Match);
        inv.Gateways.RemoveAll(Match); inv.LocalGateways.RemoveAll(Match); inv.Connections.RemoveAll(Match);
        inv.Circuits.RemoveAll(Match); inv.NatGateways.RemoveAll(Match); inv.PublicIps.RemoveAll(Match);
        inv.NetworkInterfaces.RemoveAll(Match); inv.LoadBalancers.RemoveAll(Match); inv.VirtualHubs.RemoveAll(Match);
        inv.PrivateDnsZones.RemoveAll(Match); inv.ApplicationGateways.RemoveAll(Match); inv.PaasServices.RemoveAll(Match);
        inv.WebApps.RemoveAll(Match); inv.AksClusters.RemoveAll(Match); inv.ApiManagement.RemoveAll(Match); inv.FrontDoors.RemoveAll(Match);
        inv.DnsResolvers.RemoveAll(Match); inv.DnsRulesets.RemoveAll(Match); inv.FlowLogs.RemoveAll(Match); inv.VirtualMachines.RemoveAll(Match);
        inv.ScaleSets.RemoveAll(Match); inv.AppGatewayWafPolicies.RemoveAll(w => w.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
    }

    private Task<List<JsonElement>> QueryGraphAsync(List<string> subscriptionIds, string? tenantId, CancellationToken ct) =>
        QueryGraphAsync(subscriptionIds, tenantId, GraphQuery, "resources", ct);

    private async Task<List<JsonElement>> QueryGraphAsync(List<string> subscriptionIds, string? tenantId, string query, string what, CancellationToken ct)
    {
        var rows = new List<JsonElement>();
        // Resource Graph accepts up to 1,000 subscriptions per request.
        foreach (var batch in subscriptionIds.Chunk(1000))
        {
            string? skip = null;
            do
            {
                var body = new Dictionary<string, object?>
                {
                    ["subscriptions"] = batch,
                    ["query"] = query,
                    ["options"] = new Dictionary<string, object?> { ["$top"] = 1000, ["$skipToken"] = skip, ["resultFormat"] = "objectArray" },
                };
                using var doc = await arm.PostAsync($"/providers/Microsoft.ResourceGraph/resources?api-version={ApiVersions.ResourceGraph}", body, tenantId, ct);
                foreach (var r in doc.RootElement.GetProperty("data").EnumerateArray()) rows.Add(r.Clone());
                skip = doc.RootElement.TryGetProperty("$skipToken", out var st) ? st.GetString() : null;
                Report($"Resource Graph: {rows.Count} {what}");
            } while (skip is not null);
        }
        return rows;
    }

    internal static void MapRow(Inventory inv, JsonElement row, List<JsonElement> dnsLinks)
    {
        var type = row.GetProperty("type").GetString()!.ToLowerInvariant();
        switch (type)
        {
            case "microsoft.network/virtualnetworks": inv.VirtualNetworks.Add(Mappers.Vnet(row)); break;
            case "microsoft.network/routetables": inv.RouteTables.Add(Mappers.RouteTable(row)); break;
            case "microsoft.network/networksecuritygroups": inv.NetworkSecurityGroups.Add(Mappers.Nsg(row)); break;
            case "microsoft.network/azurefirewalls": inv.Firewalls.Add(Mappers.Firewall(row)); break;
            case "microsoft.network/firewallpolicies": inv.FirewallPolicies.Add(Mappers.Policy(row)); break;
            case "microsoft.network/ipgroups": inv.IpGroups.Add(Mappers.IpGroup(row)); break;
            case "microsoft.network/virtualnetworkgateways": inv.Gateways.Add(Mappers.Gateway(row)); break;
            case "microsoft.network/localnetworkgateways": inv.LocalGateways.Add(Mappers.LocalGateway(row)); break;
            case "microsoft.network/connections": inv.Connections.Add(Mappers.Connection(row)); break;
            case "microsoft.network/expressroutecircuits": inv.Circuits.Add(Mappers.Circuit(row)); break;
            case "microsoft.network/natgateways": inv.NatGateways.Add(Mappers.Nat(row)); break;
            case "microsoft.network/publicipaddresses": inv.PublicIps.Add(Mappers.PublicIp(row)); break;
            case "microsoft.network/networkinterfaces": inv.NetworkInterfaces.Add(Mappers.Nic(row)); break;
            case "microsoft.network/loadbalancers": inv.LoadBalancers.Add(Mappers.LoadBalancer(row)); break;
            case "microsoft.network/applicationgateways": inv.ApplicationGateways.Add(Mappers.AppGateway(row)); break;
            case "microsoft.network/applicationgatewaywebapplicationfirewallpolicies": inv.AppGatewayWafPolicies.Add(Mappers.AppGatewayWaf(row)); break;
            case "microsoft.compute/virtualmachinescalesets": inv.ScaleSets.Add(Mappers.ScaleSet(row)); break;
            case "microsoft.network/virtualhubs": inv.VirtualHubs.Add(Mappers.Hub(row)); break;
            case "microsoft.network/privatednszones": inv.PrivateDnsZones.Add(Mappers.DnsZone(row)); break;
            case "microsoft.network/privatednszones/virtualnetworklinks":
                dnsLinks.Add(row.Clone());
                break;
            case "microsoft.network/dnsresolvers": inv.DnsResolvers.Add(Mappers.DnsResolver(row)); break;
            case "microsoft.network/networkwatchers/flowlogs": inv.FlowLogs.Add(Mappers.FlowLog(row)); break;
            case "microsoft.compute/virtualmachines": inv.VirtualMachines.Add(Mappers.VirtualMachine(row)); break;
            case "microsoft.network/dnsforwardingrulesets": inv.DnsRulesets.Add(Mappers.DnsRuleset(row)); break;
            case "microsoft.web/sites" or "microsoft.web/sites/slots": inv.WebApps.Add(Mappers.WebApp(row)); break;
            case "microsoft.app/containerapps": inv.WebApps.Add(Mappers.ContainerApp(row)); break;
            case "microsoft.app/managedenvironments": inv.ContainerAppsEnvironments.Add(Mappers.ManagedEnvironment(row)); break;
            case "microsoft.web/hostingenvironments": inv.AppServiceEnvironments.Add(Mappers.HostingEnvironment(row)); break;
            case "microsoft.containerservice/managedclusters": inv.AksClusters.Add(Mappers.Aks(row)); break;
            case "microsoft.apimanagement/service": inv.ApiManagement.Add(Mappers.Apim(row)); break;
            case "microsoft.cdn/profiles": if (Mappers.FrontDoor(row) is { } afd) inv.FrontDoors.Add(afd); break;
            case "microsoft.network/frontdoors": inv.FrontDoors.Add(Mappers.ClassicFrontDoor(row)); break;
            case "microsoft.network/frontdoorwebapplicationfirewallpolicies": inv.FrontDoorWafPolicies.Add(Mappers.FrontDoorWaf(row)); break;
            case "microsoft.resources/subscriptions":
                var subId = row.TryGetProperty("subscriptionId", out var sid) ? sid.GetString() : null;
                if (inv.Subscriptions.FirstOrDefault(s => s.Id.Equals(subId, StringComparison.OrdinalIgnoreCase)) is { } scanned)
                    scanned.ManagementGroups = Mappers.ManagementGroupChain(row);
                break;
            default:
                if (Mappers.PaasTypes.Contains(type)) inv.PaasServices.Add(Mappers.Paas(row));
                break;
        }
    }

    private static void AttachDnsLinks(Inventory inv, List<JsonElement> links)
    {
        foreach (var link in links)
        {
            var id = link.GetProperty("id").GetString()!;
            var zoneId = ResourceIds.Parent(id, 2);
            var zone = inv.PrivateDnsZones.FirstOrDefault(z => z.Id.Equals(zoneId, StringComparison.OrdinalIgnoreCase));
            if (zone is not null && link.TryGetProperty("properties", out var p) && p.TryGetProperty("virtualNetwork", out var vn))
                zone.LinkedVnetIds.Add(vn.GetProperty("id").GetString()!);
        }
    }

    private async Task ReadRuleGroupsAsync(FirewallPolicy pol, string? tenantId, Snapshot snap, CancellationToken ct)
    {
        try
        {
            foreach (var g in await arm.GetAllAsync($"{pol.Id}/ruleCollectionGroups?api-version={ApiVersions.Network}", tenantId, ct))
                pol.RuleCollectionGroups.Add(Mappers.RuleCollectionGroup(g));
        }
        catch (ArmException ex) when (!ex.IsUnauthorized) { snap.Meta.Warnings.Add($"Firewall policy {pol.Name}: {ex.Message}"); }
    }

    internal static void CollectExternalReferences(Inventory inv)
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Known<T>(IEnumerable<T> xs) where T : ArmResource { foreach (var x in xs) known.Add(x.Id); }
        Known(inv.VirtualNetworks); Known(inv.RouteTables); Known(inv.NetworkSecurityGroups); Known(inv.Firewalls);
        Known(inv.FirewallPolicies); Known(inv.IpGroups); Known(inv.Gateways); Known(inv.LocalGateways); Known(inv.Circuits);
        Known(inv.NatGateways); Known(inv.PublicIps); Known(inv.VirtualHubs);

        var ext = new Dictionary<string, ExternalReference>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in inv.ExternalReferences) ext[e.Id] = e;
        void Ref(string? id, string by)
        {
            if (string.IsNullOrEmpty(id) || known.Contains(id) || ext.ContainsKey(id)) return;
            ext[id] = new ExternalReference { Id = id, Kind = ResourceIds.TypeOf(id), ReferencedBy = by, Reason = "outside scan scope" };
        }
        foreach (var v in inv.VirtualNetworks)
        {
            foreach (var p in v.Peerings) Ref(p.RemoteVnetId, p.Id);
            foreach (var s in v.Subnets) { Ref(s.NetworkSecurityGroupId, s.Id); Ref(s.RouteTableId, s.Id); Ref(s.NatGatewayId, s.Id); }
        }
        foreach (var p in inv.FirewallPolicies)
        {
            Ref(p.BasePolicyId, p.Id);
            foreach (var r in p.RuleCollectionGroups.SelectMany(g => g.RuleCollections).SelectMany(c => c.Rules))
                foreach (var ig in r.SourceIpGroups.Concat(r.DestinationIpGroups)) Ref(ig, p.Id);
        }
        foreach (var f in inv.Firewalls) Ref(f.FirewallPolicyId, f.Id);
        foreach (var c in inv.Connections) { Ref(c.ExpressRouteCircuitId, c.Id); Ref(c.LocalNetworkGatewayId, c.Id); }
        inv.ExternalReferences = ext.Values.OrderBy(e => e.Id, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private async Task FollowReferencesAsync(Snapshot snap, Func<string, string?> tenantFor, CancellationToken ct)
    {
        var inv = snap.Inventory;
        // Two rounds: a followed policy can reference a parent policy or IP group.
        for (int round = 0; round < 2; round++)
        {
            foreach (var e in inv.ExternalReferences.Where(e => !e.Followed && e.Reason == "outside scan scope").ToList())
            {
                var version = ApiVersions.Network;
                arm.Scope.AllowResource(e.Id);
                try
                {
                    using var doc = await arm.GetAsync($"{e.Id}?api-version={version}", tenantFor(e.Id), ct);
                    var r = doc.RootElement.Clone();
                    switch (e.Kind.ToLowerInvariant())
                    {
                        case "virtualnetworks": inv.VirtualNetworks.Add(Mappers.Vnet(r)); break;
                        case "firewallpolicies":
                            var pol = Mappers.Policy(r);
                            await ReadRuleGroupsAsync(pol, tenantFor(e.Id), snap, ct); // before adding, so a stop here leaves no half-read policy
                            inv.FirewallPolicies.Add(pol);
                            break;
                        case "ipgroups": inv.IpGroups.Add(Mappers.IpGroup(r)); break;
                        case "expressroutecircuits": inv.Circuits.Add(Mappers.Circuit(r)); break;
                        case "routetables": inv.RouteTables.Add(Mappers.RouteTable(r)); break;
                        case "networksecuritygroups": inv.NetworkSecurityGroups.Add(Mappers.Nsg(r)); break;
                        case "natgateways": inv.NatGateways.Add(Mappers.Nat(r)); break;
                        case "localnetworkgateways": inv.LocalGateways.Add(Mappers.LocalGateway(r)); break;
                    }
                    e.Followed = true;
                    e.Reason = "followed by id";
                    Report($"Followed reference {e.Name}");
                }
                // One unreadable reference must never stop the scan: it is marked not readable, named in a warning, and the scan goes on.
                // A refused or expired sign-in (a plain 401) still stops it, so the user can sign in again and resume.
                catch (Exception ex) when (ex is ArmException { IsUnauthorized: false } or TimeoutException or JsonException or KeyNotFoundException or InvalidOperationException
                                           && ex is not ReadOnlyViolationException and not ScopeViolationException)
                {
                    e.Reason = UnreadableReason(ex);
                    snap.Meta.Warnings.Add(UnreadableWarning(e, ex));
                    Report($"Couldn't read reference {e.Name}: {e.Reason}");
                }
            }
            var followed = inv.ExternalReferences.Where(x => x.Followed).ToList();
            CollectExternalReferences(inv);
            foreach (var f in followed)
                if (inv.ExternalReferences.FirstOrDefault(x => x.Id.Equals(f.Id, StringComparison.OrdinalIgnoreCase)) is null) inv.ExternalReferences.Add(f);
        }
        // A followed VNet is now in the inventory; remove it from the external list so it is drawn normally.
        inv.ExternalReferences.RemoveAll(e => e.Followed && e.Kind.Equals("virtualNetworks", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The reason an out-of-scope reference shows when it couldn't be read.</summary>
    public static string UnreadableReason(Exception ex) => ex switch
    {
        ArmException { IsForbidden: true } => "no read access",
        ArmException { IsWrongTenant: true } => "in another tenant",
        ArmException { Code: "NotCollected" } => "not in the collection",
        ArmException { Status: System.Net.HttpStatusCode.NotFound } => "not found",
        ArmException a => $"not readable ({(int)a.Status})",
        TimeoutException => "not readable (timed out)",
        _ => "not readable",
    };

    /// <summary>The scan warning for an out-of-scope reference that couldn't be read: what it is, what points at it, and what read it needs.</summary>
    public static string UnreadableWarning(ExternalReference e, Exception ex)
    {
        var sub = ResourceIds.SubscriptionOf(e.Id);
        var where = sub.Length > 0 ? $" in subscription {sub}" : "";
        var by = e.ReferencedBy.Length > 0 ? $", referenced by {ResourceIds.NameOf(e.ReferencedBy)}," : "";
        var action = ReadActionFor(e.Id);
        var why = ex switch
        {
            ArmException { IsForbidden: true } => $"you don't have read access to it (it needs {action}, for example the Reader role on it or its subscription)",
            ArmException { IsWrongTenant: true } => "it is in another Microsoft Entra tenant than the one you signed in to (scan that tenant to read it)",
            ArmException { Code: "NotCollected" } => "the offline collection doesn't hold it",
            ArmException { Status: System.Net.HttpStatusCode.NotFound } => "it wasn't found (it may have been deleted, or its subscription isn't visible to you)",
            _ => ex.Message,
        };
        return $"Out-of-scope reference {e.Name}{where}{by} couldn't be read: {why}. It is shown as not readable and the scan carried on without it.";
    }

    /// <summary>The ARM read action for a resource id, e.g. Microsoft.Network/virtualNetworks/read.</summary>
    public static string ReadActionFor(string id)
    {
        var parts = id.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var i = Array.FindLastIndex(parts, p => p.Equals("providers", StringComparison.OrdinalIgnoreCase));
        if (i < 0 || i + 2 >= parts.Length) return "*/read";
        var segments = new List<string> { parts[i + 1] };
        for (int k = i + 2; k < parts.Length; k += 2) segments.Add(parts[k]);
        return string.Join('/', segments) + "/read";
    }

    /// <summary>The read-only action that lists the Network Manager security admin rules applied to a VNet.</summary>
    public static string AdminRulesPath(string vnetId) => $"{vnetId}/listNetworkManagerEffectiveSecurityAdminRules?api-version={ApiVersions.Network}";

    private async Task ReadEffectiveStateAsync(Snapshot snap, ScanCheckpoint cp, Func<string, string?> tenantFor, bool readAdminRules, CancellationToken ct)
    {
        var inv = snap.Inventory;
        // Routes and NSG rules are separate role actions, so a 403 on one must not stop the other.
        // Keyed by subscription id; ConcurrentDictionary because the NIC calls run in parallel.
        var denied = new System.Collections.Concurrent.ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        var nsgDenied = new System.Collections.Concurrent.ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

        // One running-VM NIC per subnet (effective routes need an attached, running VM).
        var samples = inv.NetworkInterfaces.Where(n => n.VirtualMachineId is not null && n.SubnetId is not null)
            .GroupBy(n => n.SubnetId!, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.OrderBy(n => n.Name, StringComparer.OrdinalIgnoreCase).First()).ToList();

        // VNets of the scanned subscriptions only, as the offline script reads them (not ones followed into other subscriptions).
        var scanned = inv.Subscriptions.Select(x => x.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var adminVnets = readAdminRules ? inv.VirtualNetworks.Where(v => scanned.Contains(v.SubscriptionId)).ToList() : [];
        int effTotal = samples.Count * 2 + inv.Gateways.Count + inv.VirtualHubs.Where(h => h.IsRouteServer).Sum(h => h.BgpPeers?.Count ?? 0) + adminVnets.Count, effDone = 0;
        _steps.Report(ScanStage.EffectiveState, samples.Count == 0 ? "No running VMs to read" : $"{samples.Count} subnet{(samples.Count == 1 ? "" : "s")} with a running VM", 0, effTotal);
        void EffStep(string what) => _steps.Report(ScanStage.EffectiveState, what, Interlocked.Increment(ref effDone), effTotal);

        var tasks = samples.Select(async nic =>
        {
            if (!denied.ContainsKey(nic.SubscriptionId) && !cp.IsDone($"eff:{nic.Id}"))
            {
                try
                {
                    Report($"Effective routes for {nic.Name}");
                    using var doc = await arm.PostLongRunningAsync($"{nic.Id}/effectiveRouteTable?api-version={ApiVersions.Network}", tenantFor(nic.Id), ct: ct);
                    lock (inv) inv.EffectiveRoutes[nic.Id] = Mappers.EffectiveRoutes(doc.RootElement);
                    cp.MarkDone($"eff:{nic.Id}");
                }
                catch (ArmException ex) when (ex.IsForbidden) { denied.TryAdd(nic.SubscriptionId, 0); }
                catch (Exception ex) when (ex is ArmException { IsUnauthorized: false } or TimeoutException)
                {
                    lock (snap.Meta.Warnings) snap.Meta.Warnings.Add($"Effective routes for {nic.Name}: {ex.Message}");
                }
            }
            EffStep($"Effective routes for {nic.Name}");

            // Same NIC: the NSG rules Azure actually applies (subnet and NIC NSGs, service tags expanded).
            if (!nsgDenied.ContainsKey(nic.SubscriptionId) && !cp.IsDone($"effnsg:{nic.Id}"))
            {
                try
                {
                    Report($"Effective NSG rules for {nic.Name}");
                    using var nsgDoc = await arm.PostLongRunningAsync($"{nic.Id}/effectiveNetworkSecurityGroups?api-version={ApiVersions.Network}", tenantFor(nic.Id), ct: ct);
                    lock (inv) inv.EffectiveNsgs[nic.Id] = Mappers.EffectiveNsgs(nsgDoc.RootElement);
                    cp.MarkDone($"effnsg:{nic.Id}");
                }
                catch (ArmException ex) when (ex.IsForbidden) { nsgDenied.TryAdd(nic.SubscriptionId, 0); }
                catch (Exception ex) when (ex is ArmException { IsUnauthorized: false } or TimeoutException)
                {
                    lock (snap.Meta.Warnings) snap.Meta.Warnings.Add($"Effective NSG rules for {nic.Name}: {ex.Message}");
                }
            }
            EffStep($"Effective NSG rules for {nic.Name}");
        });
        await Task.WhenAll(tasks);

        foreach (var gw in inv.Gateways)
        {
            EffStep($"BGP learned routes for {gw.Name}");
            if (denied.ContainsKey(gw.SubscriptionId) || cp.IsDone($"learned:{gw.Id}")) continue;
            try
            {
                Report($"BGP learned routes for {gw.Name} (can take a minute)");
                using var doc = await arm.PostLongRunningAsync($"{gw.Id}/getLearnedRoutes?api-version={ApiVersions.Network}", tenantFor(gw.Id), TimeSpan.FromMinutes(3), ct);
                inv.LearnedRoutes[gw.Id] = Mappers.LearnedRoutes(doc.RootElement);
                cp.MarkDone($"learned:{gw.Id}");
            }
            catch (ArmException ex) when (ex.IsForbidden) { denied.TryAdd(gw.SubscriptionId, 0); }
            catch (Exception ex) when (ex is ArmException { IsUnauthorized: false } or TimeoutException)
            {
                snap.Meta.Warnings.Add($"Learned routes for {gw.Name}: {ex.Message}");
            }
        }
        // Routes each Route Server learned from its BGP peers (NVAs): these reach the VNet's subnets without any route table.
        foreach (var rs in inv.VirtualHubs.Where(h => h.IsRouteServer))
            foreach (var peer in rs.BgpPeers ?? [])
            {
                EffStep($"Routes {rs.Name} learned from {peer.Name}");
                if (denied.ContainsKey(rs.SubscriptionId) || cp.IsDone($"rslearned:{peer.Id}")) continue;
                try
                {
                    Report($"Routes {rs.Name} learned from {peer.Name} (can take a minute)");
                    using var doc = await arm.PostLongRunningAsync(PeerLearnedRoutesPath(peer.Id), tenantFor(rs.Id), TimeSpan.FromMinutes(3), ct);
                    inv.LearnedRoutes[peer.Id] = Mappers.RouteServerLearned(doc.RootElement);
                    cp.MarkDone($"rslearned:{peer.Id}");
                }
                catch (ArmException ex) when (ex.IsForbidden) { denied.TryAdd(rs.SubscriptionId, 0); }
                catch (Exception ex) when (ex is ArmException { IsUnauthorized: false } or TimeoutException)
                {
                    snap.Meta.Warnings.Add($"Learned routes for {rs.Name} peer {peer.Name}: {ex.Message}");
                }
            }
        // Azure Virtual Network Manager security admin rules in effect on each VNet (evaluated before NSGs).
        var adminDenied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var vnet in adminVnets)
        {
            EffStep($"Network Manager admin rules for {vnet.Name}");
            if (adminDenied.Contains(vnet.SubscriptionId) || cp.IsDone($"admin:{vnet.Id}")) continue;
            try
            {
                Report($"Network Manager admin rules for {vnet.Name}");
                using var doc = await arm.PostAsync(AdminRulesPath(vnet.Id), new { }, tenantFor(vnet.Id), ct);
                vnet.AdminRules = Mappers.AdminRules(doc.RootElement);
                if (doc.RootElement.TryGetProperty("skipToken", out var skip) && skip.ValueKind == JsonValueKind.String && skip.GetString() is { Length: > 0 })
                    snap.Meta.Warnings.Add($"Network Manager admin rules for {vnet.Name}: only the first page was read, so some rules may be missing.");
                cp.MarkDone($"admin:{vnet.Id}");
            }
            catch (ArmException ex) when (ex.IsForbidden) { adminDenied.Add(vnet.SubscriptionId); }
            catch (Exception ex) when (ex is ArmException { IsUnauthorized: false } or TimeoutException)
            {
                snap.Meta.Warnings.Add($"Network Manager admin rules for {vnet.Name}: {ex.Message}");
            }
        }
        string SubName(string sub) => inv.Subscriptions.FirstOrDefault(x => x.Id.Equals(sub, StringComparison.OrdinalIgnoreCase))?.Name ?? sub;
        foreach (var sub in adminDenied.Order(StringComparer.OrdinalIgnoreCase))
            snap.Meta.Warnings.Add($"Network Manager admin rules were denied in subscription {SubName(sub)}, so exposure there ignores them. The role needs Microsoft.Network/virtualNetworks/listNetworkManagerEffectiveSecurityAdminRules/action.");
        foreach (var sub in denied.Keys.Order(StringComparer.OrdinalIgnoreCase))
            snap.Meta.Warnings.Add($"Effective state was denied in subscription {SubName(sub)}: routes there are computed, not verified. Assign the Network Effective State Reader role to verify them.");
        foreach (var sub in nsgDenied.Keys.Order(StringComparer.OrdinalIgnoreCase))
            snap.Meta.Warnings.Add($"Effective NSG rules were denied in subscription {SubName(sub)}: the NSG view there is computed, not verified. The role needs Microsoft.Network/networkInterfaces/effectiveNetworkSecurityGroups/action.");
    }
}
