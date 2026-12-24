using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Core;
using AzScope.Core.Access;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Offline;

namespace AzScope.Core.Tests;

/// <summary>
/// The Access module (Azure RBAC): discovery, findings, the read-only guards, and the standalone collection script
/// run against a fake az CLI, whose import must match a live read of the same estate.
/// </summary>
public class AccessTests
{
    private const string SubA = "aaaaaaaa-0000-4000-8000-000000000001";
    private const string SubC = "cccccccc-0000-4000-8000-000000000003";
    private const string Tenant = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";

    private const string Alice = "a1000000-0000-4000-8000-000000000001";   // member user, Owner at the tenant root
    private const string Bob = "b2000000-0000-4000-8000-000000000002";     // guest, Owner on A
    private const string Carol = "c3000000-0000-4000-8000-000000000003";   // disabled, Owner on A
    private const string Dave = "d4000000-0000-4000-8000-000000000004";    // Owner on A, activated through PIM
    private const string Erin = "e5000000-0000-4000-8000-000000000005";    // PIM-eligible Owner on A
    private const string Gone = "f6000000-0000-4000-8000-000000000006";    // deleted
    private const string GrpPlatform = "a7000000-0000-4000-8000-000000000007";
    private const string GrpOps = "a8000000-0000-4000-8000-000000000008";
    private const string SpPipeline = "a9000000-0000-4000-8000-000000000009";
    private const string SpReader = "a9100000-0000-4000-8000-000000000091";
    private const string GraphSpObject = "93000000-0000-4000-8000-000000000093";
    private const string PipelineAppId = "a9a00000-0000-4000-8000-0000000000a9";
    private const string Gus = "a6600000-0000-4000-8000-000000000066";     // guest inside grp-ops
    private const string BreakGlass = "b9000000-0000-4000-8000-00000000000b";   // standing Global Administrator, excluded from the admin MFA policy
    private const string Fiona = "f1000000-0000-4000-8000-0000000000f1";   // PIM for Groups eligible for grp-ops (when it holds an Entra role)
    private const string GrpOnCall = "a1200000-0000-4000-8000-000000000012";   // eligible for grp-ops as a group
    private const string Hank = "a1300000-0000-4000-8000-000000000013";    // inside grp-oncall
    private const string Ivy = "a1400000-0000-4000-8000-000000000014";     // inside grp-oncall, disabled

    private const string PlatformOps = "11110000-0000-4000-8000-00000000c001";   // custom, "*"
    private const string Deployer = "22220000-0000-4000-8000-00000000c002";      // custom, defined only for C

    // ---------- discovery and findings ----------

    [Fact]
    public async Task Authentication_methods_show_admins_without_strong_mfa_and_the_gaps_in_conditional_access()
    {
        var r = await Live(new Estate());
        var e = r.Entra!;
        Assert.True(e.RegistrationRead);
        // Both pages were counted; George (a member with MFA and no role) is only counted, not listed.
        Assert.Equal(7, e.Totals().Users);
        Assert.Equal(6, e.Registrations.Count);
        Assert.DoesNotContain(e.Registrations, u => u.UserPrincipalName.StartsWith("george"));
        Assert.Equal(6, e.RegistrationTotals!.Members);
        Assert.Equal(1, e.RegistrationTotals.Guests);
        Assert.True(e.AuthMethodsPolicyRead);
        Assert.Equal("migrationInProgress", e.AuthMethodsMigration);
        Assert.DoesNotContain(e.Notes(), n => n.Contains("authentication methods", StringComparison.OrdinalIgnoreCase));

        var codes = r.Findings.Select(f => f.Code).ToList();
        var noMfa = Assert.Single(r.Findings, f => f.Code == "AUTH-ADMIN-NO-MFA");
        Assert.Equal(Severity.High, noMfa.Severity);
        Assert.Contains("Erin", noMfa.Detail);
        var phishable = Assert.Single(r.Findings, f => f.Code == "AUTH-ADMIN-PHISHABLE");
        Assert.Equal(Severity.Medium, phishable.Severity);   // Dave has only a phone
        Assert.Contains("alice@contoso.example", phishable.Detail);
        Assert.DoesNotContain("breakglass", phishable.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(r.Findings, f => f.Code == "AUTH-USERS-NO-MFA" && f.Title.StartsWith("2 of 6 members"));
        Assert.Contains(r.Findings, f => f.Code == "AUTH-WEAK-METHODS" && f.Title.Contains("SMS"));
        Assert.DoesNotContain("AUTH-NO-PHISHING-RESISTANT", codes);   // FIDO2 is on
        Assert.Contains("AUTH-LEGACY-POLICIES", codes);
        Assert.All(r.Findings.Where(f => f.Code.StartsWith("AUTH-")), f => Assert.True(AccessAnalyzer.IsEntraCode(f.Code)));

        var gaps = EntraAnalyzer.CaCoverage(e).ToDictionary(g => g.Key);
        Assert.Equal(CaGapStatus.Covered, gaps["admins"].Status);
        Assert.Equal(["Require MFA for admins"], gaps["admins"].Policies);
        Assert.Equal(CaGapStatus.Missing, gaps["all-users"].Status);   // only off-site
        Assert.Equal(CaGapStatus.ReportOnly, gaps["legacy"].Status);
        Assert.Equal(CaGapStatus.Missing, gaps["guests"].Status);
        Assert.Equal(CaGapStatus.Missing, gaps["azure-management"].Status);
        Assert.Contains("CA-NO-MFA-GUESTS", codes);
        Assert.Contains("CA-NO-MFA-AZURE", codes);
        Assert.Contains(r.Findings, f => f.Code == "CA-NO-SIGNIN-RISK" && f.Inferred);
        Assert.Contains("CA-NO-REGISTRATION-PROTECTION", codes);

        // Rows: privileged holders first, riskiest first.
        var rows = EntraRows.Registrations(r);
        Assert.Equal(Erin, rows[0].User.Id);
        Assert.Contains("Global Administrator (eligible)", rows[0].Roles);
        Assert.Null(rows.Single(x => x.User.Id == BreakGlass).Risk);
        Assert.Contains("access-auth-methods-users.csv", EntraCsv.All(r).Select(x => x.Name));
        var html = AccessHtml.Render(r);
        Assert.Contains("<h2>Authentication methods</h2>", html);
        Assert.Contains("<h2>Conditional Access gaps</h2>", html);
    }

    [Fact]
    public async Task A_refused_registration_report_names_the_permission_and_keeps_the_rest()
    {
        var estate = new Estate();
        estate.Set("GET", EntraDiscovery.RegistrationPath, 403, """{"error":{"code":"Authentication_RequestFromUnsupportedUserRole","message":"User is not in the allowed roles"}}""");
        var r = await Live(estate);
        Assert.False(r.Entra!.RegistrationRead);
        Assert.Empty(r.Entra.Registrations);
        Assert.Contains(r.Entra.Notes(), n => n.Contains(EntraDiscovery.RegistrationPermission) && n.Contains("Reports Reader"));
        Assert.True(r.Entra.AuthMethodsPolicyRead);
        Assert.DoesNotContain(r.Findings, f => f.Code is "AUTH-ADMIN-NO-MFA" or "AUTH-USERS-NO-MFA");
        Assert.Contains(r.Findings, f => f.Code == "AUTH-WEAK-METHODS");
    }

    [Fact]
    public async Task Workspaces_are_listed_from_every_visible_subscription_even_after_an_entra_only_scan()
    {
        const string SubSec = "dddddddd-0000-4000-8000-000000000004";
        var estate = new Estate();
        var r = AccessDiscovery.ApiResources;
        estate.Set("GET", $"/subscriptions?api-version={r}", 200, $$$"""
            {"value":[{"subscriptionId":"{{{SubA}}}","displayName":"sub-a","tenantId":"{{{Tenant}}}","state":"Enabled"},
                      {"subscriptionId":"{{{SubC}}}","displayName":"sub-c","tenantId":"{{{Tenant}}}","state":"Enabled"},
                      {"subscriptionId":"{{{SubSec}}}","displayName":"security","tenantId":"{{{Tenant}}}","state":"Enabled"},
                      {"subscriptionId":"99999999-0000-4000-8000-000000000009","displayName":"old","tenantId":"{{{Tenant}}}","state":"Disabled"},
                      {"subscriptionId":"88888888-0000-4000-8000-000000000008","displayName":"customer","tenantId":"77777777-0000-4000-8000-000000000007","state":"Enabled"}]}
            """);
        var ws = $"/subscriptions/{SubSec}/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/sentinel-prod";
        estate.Set("GET", LogAnalyticsWorkspaces.Path(SubA), 200, """{"value":[]}""");
        estate.Set("GET", LogAnalyticsWorkspaces.Path(SubC), 403, """{"error":{"code":"AuthorizationFailed","message":"no access"}}""");
        estate.Set("GET", LogAnalyticsWorkspaces.Path(SubSec), 200, $$$"""{"value":[{"id":"{{{ws}}}","name":"sentinel-prod","properties":{"customerId":"12345678-0000-4000-8000-000000000001","retentionInDays":90}}]}""");
        estate.Set("GET", LogAnalyticsWorkspaces.SentinelPath(ws), 200, """{"value":[{"id":"x","name":"default"}]}""");
        using var arm = new ArmClient(new User(), null, inner: new Handler(estate));

        // An Entra-only scan has no subscriptions of its own: every visible one in the tenant is searched.
        var subs = await LogAnalyticsWorkspaces.SearchScopeAsync(arm, Tenant, [], default);
        Assert.Equal([SubA, SubC, SubSec], subs.Select(s => s.Id).ToList());
        var listing = await LogAnalyticsWorkspaces.ListAsync(arm, subs, default);
        var found = Assert.Single(listing.Workspaces);
        Assert.True(found.Sentinel);
        Assert.Equal("security", found.SubscriptionName);
        Assert.Equal(3, listing.Subscriptions);
        Assert.Equal(["sub-c (403 AuthorizationFailed)"], listing.Refused);
        Assert.Contains("sub-c", LogAnalyticsWorkspaces.StatusText(listing, chosen: true, singleSubscription: false));

        // Nothing found says where it looked and what refused; no subscription at all says that.
        var none = LogAnalyticsWorkspaces.StatusText(new WorkspaceListing([], 2, ["sub-c (403 AuthorizationFailed)"]), false, false);
        Assert.Contains("No Log Analytics workspaces found in the 2 subscriptions", none);
        Assert.Contains("refused", none);
        Assert.Contains("can't see any subscription", LogAnalyticsWorkspaces.StatusText(new WorkspaceListing([], 0, []), false, false));
    }

    [Fact]
    public async Task Workspaces_are_found_with_one_resource_graph_query_and_sentinel_checked_for_each()
    {
        const string SubSec = "dddddddd-0000-4000-8000-000000000004";
        var estate = new Estate();
        var ws = $"/subscriptions/{SubSec}/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/sentinel-prod";
        var other = $"/subscriptions/{SubA}/resourceGroups/rg-ops/providers/Microsoft.OperationalInsights/workspaces/ops-logs";
        estate.Set("POST", $"/providers/Microsoft.ResourceGraph/resources?api-version={ApiVersions.ResourceGraph}", 200, $$$"""
            {"totalRecords":2,"count":2,"data":[
              {"id":"{{{other}}}","name":"ops-logs","subscriptionId":"{{{SubA}}}","customerId":"12345678-0000-4000-8000-000000000002","retentionInDays":30},
              {"id":"{{{ws}}}","name":"sentinel-prod","subscriptionId":"{{{SubSec}}}","customerId":"12345678-0000-4000-8000-000000000001","retentionInDays":90}]}
            """);
        estate.Set("GET", LogAnalyticsWorkspaces.SentinelPath(ws), 200, """{"value":[{"id":"x","name":"default"}]}""");
        estate.Set("GET", LogAnalyticsWorkspaces.SentinelPath(other), 200, """{"value":[]}""");
        using var arm = new ArmClient(new User(), null, inner: new Handler(estate));
        var subs = new List<AccessSubscription>
        {
            new() { Id = SubA, Name = "sub-a", TenantId = Tenant },
            new() { Id = SubSec, Name = "security", TenantId = Tenant },
        };
        var said = new List<string>();
        // No per-subscription list is in the estate: a fall back to it would find nothing.
        var listing = await LogAnalyticsWorkspaces.ListAsync(arm, subs, default, new SyncProgress<string>(said.Add));
        Assert.Equal(["sentinel-prod", "ops-logs"], listing.Workspaces.Select(w => w.Name).ToList());
        Assert.True(listing.Workspaces[0].Sentinel);
        Assert.Equal("security", listing.Workspaces[0].SubscriptionName);
        Assert.Equal(90, listing.Workspaces[0].RetentionDays);
        Assert.Empty(listing.Refused);
        Assert.Contains(said, m => m.StartsWith("Searching 2 subscriptions", StringComparison.Ordinal));
        Assert.Contains(said, m => m.Contains("Checking which have Sentinel"));
        Assert.True(listing.ViaGraph);
        Assert.Contains("only the subscriptions your sign-in can read", LogAnalyticsWorkspaces.StatusText(listing, chosen: true, singleSubscription: false));
    }

    [Fact]
    public async Task Every_resource_shows_its_direct_and_inherited_access()
    {
        var r = await Live(new Estate());
        Assert.All(r.Subscriptions, s => Assert.True(s.ResourcesRead));
        Assert.Contains(r.Resources, x => x.Name == "kv-ops");   // the second page
        Assert.Equal(7, r.Resources.Count); // 4 resource groups and 3 resources                        // 4 resource groups, 3 resources... less the duplicates
        Assert.DoesNotContain(r.Resources, x => x.Location.Length == 0);

        var scopes = new AccessScopes(r);
        var subA = Assert.Single(scopes.Roots, n => n.Scope.EndsWith(SubA));
        var rgApp = Assert.Single(subA.Children, n => n.Name == "rg-app");
        var st = Assert.Single(rgApp.Children);
        Assert.Equal("Microsoft.Storage/storageAccounts", st.Type);
        Assert.Contains(subA.Children, n => n.Name == "rg-empty" && n.Children.Count == 0);

        // The storage account has nothing assigned on it, so everything it has is inherited, nearest scope first.
        var eff = scopes.Effective(st.Scope);
        Assert.DoesNotContain(eff, e => e.Direct);
        Assert.Contains(eff, e => e.Assignment.Id.EndsWith("ra-gone") && e.From == "Resource group rg-app");
        Assert.Contains(eff, e => e.Assignment.Id.EndsWith("ra-bob") && e.FromLevel == ScopeLevel.Subscription);
        Assert.Contains(eff, e => e.FromLevel == ScopeLevel.ManagementGroup);
        Assert.Contains(eff, e => e.FromLevel == ScopeLevel.Root);
        Assert.DoesNotContain(eff, e => e.Assignment.Id.EndsWith("ra-ops"));   // another resource group's
        Assert.True(eff.FindIndex(e => e.FromLevel == ScopeLevel.ResourceGroup) < eff.FindIndex(e => e.FromLevel == ScopeLevel.Subscription));

        // At the resource group it's direct.
        Assert.Contains(scopes.Effective(rgApp.Scope), e => e.Direct && e.Assignment.Id.EndsWith("ra-gone"));
        Assert.True(subA.DirectBelow >= subA.Direct + rgApp.Direct);
    }

    [Fact]
    public void Child_resources_with_their_own_assignments_appear_under_their_resource()
    {
        var sa = $"/subscriptions/{SubA}/resourceGroups/rg-data/providers/Microsoft.Storage/storageAccounts/stdata";
        var container = $"{sa}/blobServices/default/containers/invoices";
        var r = new AccessReport
        {
            Subscriptions = [new AccessSubscription { Id = SubA, Name = "sub-a", ResourcesRead = true }],
            Resources = [new AccessResource { Id = sa, Name = "stdata", Type = "Microsoft.Storage/storageAccounts", SubscriptionId = SubA }],
            Assignments =
            [
                new AccessAssignment { Id = "a1", Scope = container, Level = ScopeLevel.Resource, PrincipalId = Alice, RoleName = "Storage Blob Data Reader", SubscriptionIds = [SubA] },
                new AccessAssignment { Id = "a2", Scope = sa, Level = ScopeLevel.Resource, PrincipalId = Bob, RoleName = "Contributor", SubscriptionIds = [SubA] },
                new AccessAssignment { Id = "a3", Scope = "/providers/Microsoft.Management/managementGroups/mg-other", Level = ScopeLevel.ManagementGroup, PrincipalId = Carol, RoleName = "Reader", SubscriptionIds = [SubC] },
            ],
        };
        var scopes = new AccessScopes(r);
        var sub = Assert.Single(scopes.Roots);
        var rg = Assert.Single(sub.Children);   // rg-data wasn't listed: filled in from the resource id
        Assert.Equal("rg-data", rg.Name);
        var node = Assert.Single(Assert.Single(rg.Children).Children);
        Assert.Equal("invoices", node.Name);
        Assert.Equal("Microsoft.Storage/storageAccounts/blobServices/containers", node.Type);
        Assert.Equal(2, sub.DirectBelow);

        var eff = scopes.Effective(container);
        Assert.Equal(["a1", "a2"], eff.Select(e => e.Assignment.Id).ToList());
        Assert.True(eff[0].Direct);
        Assert.Equal("Resource stdata", eff[1].From);
        Assert.DoesNotContain(eff, e => e.Assignment.Id == "a3");   // a management group above another subscription
        Assert.Equal([$"/subscriptions/{SubA}", $"/subscriptions/{SubA}/resourceGroups/rg-data", sa], AccessScopes.Ancestors(container).Take(3).ToList());

        // Find by name or type, and the selected scope's effective access as CSV.
        var (found, more) = scopes.Find("containers");
        Assert.False(more);
        Assert.Equal(["invoices"], found.Select(n => n.Name).ToList());
        Assert.Equal(2, scopes.Find("st", max: 1).Matches.Count + 1);   // capped: one shown, more there
        Assert.True(scopes.Find("st", max: 1).More);
        var csv = scopes.Csv(container).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, csv.Length);   // header, a1, a2
        Assert.Contains("Direct", csv[1]);
        Assert.Contains("Inherited from Resource stdata", csv[2]);
    }

    [Fact]
    public void A_refused_entra_read_still_shows_its_note_in_the_html_report()
    {
        var r = new AccessReport { Entra = new EntraReport { RolesNote = "Entra roles and Conditional Access couldn't be read: Forbidden" } };
        r.EntraWarnings = [.. r.Entra.Notes()];
        r.Warnings = ["a resource note"];
        var html = AccessHtml.Render(r);
        Assert.Contains("be read: Forbidden", html);
        Assert.True(html.IndexOf("Forbidden", StringComparison.Ordinal) > html.IndexOf("<h2>Entra roles</h2>", StringComparison.Ordinal));
        Assert.Contains("a resource note", html);

        // Entra notes without an Entra report still get their own heading.
        var bare = new AccessReport { EntraWarnings = ["Entra wasn't read: no licence"] };
        Assert.Contains("<h2>Entra roles</h2>", AccessHtml.Render(bare));
        Assert.Contains("no licence", AccessHtml.Render(bare));
    }

    [Fact]
    public void Each_page_shows_and_exports_only_its_own_findings()
    {
        var r = new AccessReport();
        foreach (var code in new[] { "ACC-OWNER", "ENTRA-GA", "PIM-PERM", "CA-NONE", "LP-UNUSED" })
            r.Findings.Add(new Finding { Code = code, Title = code });

        Assert.Equal(["ACC-OWNER"], AccessAnalyzer.ResourceFindings(r).Select(f => f.Code));
        Assert.Equal(["ENTRA-GA", "PIM-PERM", "CA-NONE", "LP-UNUSED"], AccessAnalyzer.EntraFindings(r).Select(f => f.Code));
        Assert.DoesNotContain("ENTRA-GA", AccessCsv.Findings(r, entra: false));
        Assert.DoesNotContain("ACC-OWNER", AccessCsv.Findings(r, entra: true));
        Assert.Contains("ACC-OWNER", AccessCsv.Findings(r));
    }

    [Fact]
    public async Task Reads_assignments_at_every_level_and_flags_the_risky_ones()
    {
        var report = await Live(new Estate());

        Assert.Equal(2, report.Subscriptions.Count);
        Assert.True(report.DirectoryRead);
        // Root and management group assignments are listed in both subscriptions but kept once, applying to both.
        var root = Assert.Single(report.Assignments, a => a.Level == ScopeLevel.Root);
        Assert.Equal([SubA, SubC], root.SubscriptionIds.Order());
        Assert.Contains(report.Assignments, a => a.Level == ScopeLevel.ManagementGroup && a.RoleName == "Contributor");
        Assert.Contains(report.Assignments, a => a.Level == ScopeLevel.ResourceGroup && a.RoleName == "Deployer");   // custom role read by id
        var eligible = Assert.Single(report.Assignments, a => a.State == AssignmentState.Eligible);
        Assert.Equal(Erin, eligible.PrincipalId);
        Assert.True(report.Assignments.Single(a => a.PrincipalId == Dave).PimActivated);

        var codes = report.Findings.Select(f => f.Code).ToList();
        Assert.Contains("ACC-HIGH-SCOPE", codes);
        Assert.Equal(Severity.High, report.Findings.First(f => f.Code == "ACC-HIGH-SCOPE" && f.Detail.Contains("alice")).Severity);
        Assert.Contains(report.Findings, f => f.Code == "ACC-HIGH-SCOPE" && f.Severity == Severity.Medium && f.Title.StartsWith("Contributor"));
        Assert.Contains(report.Findings, f => f.Code == "ACC-GUEST-PRIV" && f.Detail.Contains("Bob"));
        Assert.Contains(report.Findings, f => f.Code == "ACC-SP-GRANT" && f.Detail.Contains("sp-pipeline"));
        Assert.Contains(report.Findings, f => f.Code == "ACC-ORPHANED" && f.Detail.Contains(Gone));
        Assert.Contains(report.Findings, f => f.Code == "ACC-DISABLED" && f.Detail.Contains("Carol"));
        Assert.Contains(report.Findings, f => f.Code == "ACC-MANY-OWNERS" && f.Title.Contains("sub-a"));
        Assert.Contains(report.Findings, f => f.Code == "ACC-ONE-OWNER" && f.Title.Contains("sub-c"));
        Assert.Contains(report.Findings, f => f.Code == "ACC-CUSTOM-WILDCARD" && f.Title.Contains("Platform Ops"));
        // Dave's Owner is a PIM activation, so it isn't standing access; Bob's is.
        Assert.DoesNotContain(report.Findings, f => f.Code == "ACC-STANDING-OWNER" && f.Detail.Contains("Dave"));
        Assert.Contains(report.Findings, f => f.Code == "ACC-STANDING-OWNER" && f.Detail.Contains("Bob"));
        // Subscription C has no PIM (no P2): noted, not failed.
        Assert.False(report.Subscriptions.Single(s => s.Id == SubC).PimRead);
        Assert.True(report.Subscriptions.Single(s => s.Id == SubA).PimRead);
        // Riskiest first.
        Assert.Equal(Severity.High, report.Findings[0].Severity);
    }

    [Fact]
    public async Task A_directory_that_refuses_reads_is_a_warning_and_nobody_is_called_deleted()
    {
        var estate = new Estate { GraphStatus = 403 };
        var report = await Live(estate);
        Assert.False(report.DirectoryRead);
        Assert.Contains(report.Warnings, w => w.Contains("can't read the directory"));
        Assert.DoesNotContain(report.Findings, f => f.Code == "ACC-ORPHANED");
        Assert.NotEmpty(report.Assignments);
        // PIM still names the eligible principal.
        Assert.Equal("Erin (erin@contoso.example)", report.Principal(Erin)!.DisplayName);
    }

    [Fact]
    public async Task Assignments_that_cant_be_read_in_one_subscription_dont_stop_the_others()
    {
        var estate = new Estate();
        estate.Set("GET", AccessDiscovery.AssignmentsPath(SubC), 403, """{"error":{"code":"AuthorizationFailed","message":"no"}}""");
        var report = await Live(estate);
        Assert.False(report.Subscriptions.Single(s => s.Id == SubC).AssignmentsRead);
        Assert.Contains(report.Warnings, w => w.Contains("Role assignments in sub-c"));
        Assert.Contains(report.Assignments, a => a.PrincipalId == Bob);
    }

    [Theory]
    [InlineData("app-token")]
    [InlineData("bad-json")]
    [InlineData("timeout")]
    public async Task The_access_step_never_throws_away_a_finished_network_scan(string failure)
    {
        var snap = new Snapshot();
        snap.Inventory.Subscriptions.Add(new SubscriptionInfo { Id = SubA, Name = "sub-a", TenantId = Tenant });
        snap.Inventory.VirtualNetworks.Add(new VirtualNetwork { Id = $"/subscriptions/{SubA}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v", Name = "v" });
        var estate = new Estate();
        if (failure == "bad-json") estate.Set("GET", AccessDiscovery.AssignmentsPath(SubA), 200, "{not json");
        HttpMessageHandler handler = failure == "timeout" ? new Throwing(new TimeoutException("The Graph request timed out.")) : new Handler(estate);
        using var arm = new ArmClient(new User(), null, inner: new Handler(estate));
        using var graph = new GraphClient(new User(app: failure == "app-token"), Tenant, inner: handler);
        var id = await AccessDiscovery.ScanAsync(arm, AccessDiscovery.TargetsOf(snap), () => new GraphDirectory(graph));
        Assert.Single(snap.Inventory.VirtualNetworks);
        Assert.NotNull(id.Access);
        Assert.Contains(id.Access.Warnings, w => w.StartsWith("Access wasn't read") || w.Contains("directory"));
        // Cancellation still cancels.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => AccessDiscovery.ScanAsync(arm, AccessDiscovery.TargetsOf(snap), () => null, ct: cts.Token));
    }

    private sealed class Throwing(Exception ex) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => throw ex;
    }

    // ---------- Entra roles, PIM settings and Conditional Access ----------

    [Fact]
    public async Task Entra_roles_pim_settings_and_conditional_access_are_read_and_flagged()
    {
        var report = await Live(new Estate());
        var e = report.Entra!;
        Assert.True(e.RolesRead && e.PimRead && e.RoleSettingsRead && e.ConditionalAccessRead);
        Assert.False(e.SecurityDefaults);
        Assert.Equal(7, e.Assignments.Count(a => a.State == AssignmentState.Active));   // second page followed
        var erin = Assert.Single(e.Assignments, a => a.State == AssignmentState.Eligible);
        Assert.Equal(Erin, erin.PrincipalId);
        Assert.True(e.Assignments.Single(a => a.PrincipalId == Dave).PimActivated);
        Assert.Equal("Global Administrator", e.Assignments.Single(a => a.Id == "ea-alice").RoleName);
        var ga = e.RoleSettings.Single(x => x.RoleDefinitionId == EntraRoles.GlobalAdministrator);
        Assert.Equal(TimeSpan.FromHours(10), ga.MaxActivation);
        Assert.False(ga.RequiresMfa);
        Assert.True(ga.RequiresJustification && ga.PermanentActiveAllowed);
        Assert.Equal(4, e.Policies.Count);
        // Entra principals are looked up with the RBAC ones.
        Assert.Equal("Break Glass", report.Principal(BreakGlass)!.DisplayName);

        var f = report.Findings;
        Assert.Contains(f, x => x.Code == "ENTRA-STANDING-PRIV" && x.ResourceId == "ea-alice" && !x.Inferred);
        Assert.Contains(f, x => x.Code == "ENTRA-STANDING-PRIV" && x.ResourceId == "ea-bg" && x.Inferred && x.Detail.Contains("break-glass"));
        Assert.DoesNotContain(f, x => x.Code == "ENTRA-STANDING-PRIV" && x.ResourceId == "ea-dave");   // a PIM activation
        Assert.Contains(f, x => x.Code == "ENTRA-GUEST-PRIV" && x.Detail.Contains("Bob"));
        Assert.Contains(f, x => x.Code == "ENTRA-SP-PRIV" && x.Severity == Severity.High && x.Detail.Contains("sp-pipeline"));
        Assert.Contains(f, x => x.Code == "ENTRA-DISABLED" && x.Severity == Severity.Low && x.Detail.Contains("Carol"));
        Assert.Contains(f, x => x.Code == "ENTRA-ORPHANED" && x.Detail.Contains(Gone));
        Assert.Contains(f, x => x.Code == "PIM-NO-MFA" && x.Title.StartsWith("Global Administrator") && x.Severity == Severity.Medium);   // CA covers admins at sign-in
        Assert.Contains(f, x => x.Code == "PIM-NO-APPROVAL" && x.Title.StartsWith("Global Administrator"));
        Assert.Contains(f, x => x.Code == "PIM-LONG-ACTIVATION" && x.Title.Contains("10 hours"));
        Assert.Contains(f, x => x.Code == "PIM-PERMANENT-ACTIVE");
        Assert.DoesNotContain(f, x => x.Code.StartsWith("PIM-") && x.Title.StartsWith("User Administrator"));   // MFA on, 8h, nobody eligible
        Assert.DoesNotContain(f, x => x.Code == "CA-NO-MFA-ADMINS");
        Assert.Contains(f, x => x.Code == "CA-NO-MFA-ALL");   // the all-users policy skips trusted locations
        Assert.Contains(f, x => x.Code == "CA-LEGACY-AUTH");  // the block is only report-only
        Assert.Contains(f, x => x.Code == "CA-REPORT-ONLY" && x.Detail.Contains("Block legacy authentication"));
        Assert.Contains(f, x => x.Code == "CA-DISABLED" && x.Severity == Severity.Info);
        Assert.Contains(f, x => x.Code == "CA-EXCLUDES-ADMINS" && x.Detail.Contains("Break Glass"));
        Assert.DoesNotContain(f, x => x.Code == "ENTRA-GA-COUNT" || x.Code == "ENTRA-GA-ONE");   // four
        Assert.Equal(f.OrderByDescending(x => x.Severity).Select(x => x.Severity), f.Select(x => x.Severity));
    }

    [Fact]
    public async Task A_missing_licence_or_permission_is_a_note_not_a_failure()
    {
        var estate = new Estate();
        estate.Set("GET", EntraDiscovery.EligiblePath, 400, """{"error":{"code":"AadPremiumLicenseRequired","message":"The tenant needs an AAD Premium 2 license."}}""");
        estate.Set("GET", EntraDiscovery.SettingsPath, 400, """{"error":{"code":"AadPremiumLicenseRequired","message":"The tenant needs an AAD Premium 2 license."}}""");
        estate.Set("GET", EntraDiscovery.PoliciesPath, 403, """{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}""");
        var report = await Live(estate);
        var e = report.Entra!;
        Assert.True(e.RolesRead);
        Assert.False(e.PimRead || e.RoleSettingsRead || e.ConditionalAccessRead);
        Assert.Contains("Entra ID P2", e.PimNote);
        Assert.Contains("can't read Conditional Access", e.ConditionalAccessNote);
        Assert.Contains("Policy.Read.All", e.ConditionalAccessNote);
        Assert.Contains(report.EntraWarnings, w => w.Contains("Entra ID P2"));
        Assert.Contains(report.EntraWarnings, w => w.Contains("Conditional Access"));
        Assert.DoesNotContain(report.Warnings, w => w.Contains("Entra ID P2"));   // kept apart, so a resource rescan keeps them
        Assert.DoesNotContain(report.Findings, x => x.Code.StartsWith("CA-") || x.Code.StartsWith("PIM-"));
        Assert.Contains(report.Findings, x => x.Code == "ENTRA-STANDING-PRIV" && x.Detail.Contains("Entra ID P2"));
        Assert.NotEmpty(report.Assignments);   // RBAC unaffected
    }

    [Fact]
    public async Task An_entra_read_that_breaks_never_loses_the_rbac_read()
    {
        var estate = new Estate();
        estate.Set("GET", EntraDiscovery.RolesPath, 200, "{not json");
        var report = await Live(estate);
        Assert.NotEmpty(report.Assignments);
        Assert.Contains("couldn't be read", report.Entra!.RolesNote);
        Assert.Contains(report.EntraWarnings, w => w.Contains("Entra roles and Conditional Access couldn't be read"));
    }

    [Fact]
    public async Task Entra_exports_carry_roles_settings_and_policies()
    {
        var report = await Live(new Estate());
        var names = AccessCsv.All(report).Select(x => x.Name).ToList();
        Assert.Contains("access-entra-roles.csv", names);
        Assert.Contains("access-pim-settings.csv", names);
        Assert.Contains("access-conditional-access.csv", names);
        var roles = EntraCsv.Roles(report);
        Assert.Contains("Break Glass (breakglass@contoso.example)", roles);
        Assert.Contains("Activated via PIM", roles);
        Assert.Contains("No MFA, justification, up to 10 hours", roles);
        var ca = EntraCsv.Policies(report);
        Assert.Contains("roles Global Administrator; except Break Glass (breakglass@contoso.example)", ca);
        Assert.Contains("locations: All except 1", ca);
        Assert.Contains("Report-only", ca);
        var html = AccessHtml.Render(report);
        Assert.Contains("<h2>Conditional Access</h2>", html);
        Assert.Contains("Require MFA for admins", html);
        Assert.StartsWith("https://entra.microsoft.com/", EntraRows.Build(report)[0].PortalUrl);
    }

    [Fact]
    public void Every_entra_read_passes_the_graph_guard_and_never_expands_a_principal()
    {
        Assert.All(EntraDiscovery.Reads, r => Assert.True(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri(GraphClient.Endpoint, r)), r));
        Assert.True(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri(GraphClient.Endpoint, EntraDiscovery.AuditPath(Alice, DateTimeOffset.UtcNow))));
        // An expanded service principal or application would carry credential metadata; principal lookups always $select.
        Assert.All(EntraDiscovery.Reads, r => Assert.DoesNotContain("principal", r.Split('?').ElementAtOrDefault(1) ?? "", StringComparison.OrdinalIgnoreCase));
        Assert.All(GraphDirectory.Requests([(Alice, "User"), (GrpOps, "Group"), (SpPipeline, "ServicePrincipal")]), r => Assert.Contains("&$select=", r));
    }

    // ---------- least privilege from the audit log ----------

    [Fact]
    public async Task The_audit_log_suggests_a_smaller_role_for_what_each_admin_actually_changed()
    {
        var report = await Live(new Estate());
        var e = report.Entra!;
        Assert.True(e.AuditRead);
        Assert.Equal(30, e.AuditDays);
        var alice = e.Activity.Single(a => a.PrincipalId == Alice);
        // Failures and PIM activations don't count; the second page is read.
        Assert.Equal(4, alice.Changes);
        Assert.Equal(3, alice.Activities.Single(a => a.Activity == "Add member to group").Count);

        var rows = EntraLeastPrivilege.Review(report);
        var a = rows.Single(x => x.PrincipalId == Alice);
        Assert.Equal("LP-REDUCE", a.Code);
        Assert.Equal(Severity.Medium, a.Risk);
        Assert.Equal("Groups Administrator", a.NeededRoles);
        Assert.Contains("instead of Global Administrator", a.Suggestion);
        Assert.Equal("User Administrator", rows.Single(x => x.PrincipalId == Dave).NeededRoles);
        Assert.Equal("Helpdesk Administrator", rows.Single(x => x.PrincipalId == Bob).NeededRoles);
        // The break-glass account is expected to be unused; an eligible one isn't standing access.
        Assert.Null(rows.Single(x => x.PrincipalId == BreakGlass).Code);
        Assert.Contains("break-glass", rows.Single(x => x.PrincipalId == BreakGlass).Suggestion);
        Assert.Null(rows.Single(x => x.PrincipalId == Erin).Code);
        // Not privileged, a service principal, or deleted: not reviewed.
        Assert.DoesNotContain(rows, x => x.PrincipalId is Carol or SpPipeline or Gone);

        var f = report.Findings.Single(x => x.Code == "LP-REDUCE" && x.ResourceId == $"entra-lp/{Alice}");
        Assert.True(f.Inferred);
        Assert.Contains("Add member to group (3)", f.Detail);
        Assert.Contains("records changes, not reads", f.Detail);
        Assert.Contains("access-least-privilege.csv", AccessCsv.All(report).Select(x => x.Name));
        Assert.Contains("Groups Administrator", EntraCsv.LeastPrivilege(report));
        Assert.Contains("<h2>Least privilege</h2>", AccessHtml.Render(report));
    }

    [Fact]
    public async Task The_role_report_lists_every_users_entra_roles_and_the_minimum_role_they_need()
    {
        var report = await Live(new Estate());
        var e = report.Entra!;
        // A non-privileged role: listed, but there is no review behind it.
        const string reader = "88d8e3e3-8f55-4a1e-953a-9b9898b8876b", nina = "a1400000-0000-4000-8000-000000000014";
        e.Roles.Add(new EntraRoleDef { Id = reader, TemplateId = reader, DisplayName = "Directory Readers", IsPrivileged = false });
        e.Assignments.Add(new EntraAssignment { Id = "nina-reader", RoleDefinitionId = reader, RoleName = "Directory Readers", PrincipalId = nina, PrincipalType = "User", PrincipalHint = "<b>Nina</b>" });
        e.Assignments.Add(new EntraAssignment { Id = "alice-reader", RoleDefinitionId = reader, RoleName = "Directory Readers", PrincipalId = Alice, PrincipalType = "User" });

        var rows = EntraRoleReport.Rows(report);
        var alice = rows.Single(x => x.PrincipalId == Alice);
        Assert.Equal(RoleReportStatus.CanReduce, alice.Status);
        Assert.Equal(["Groups Administrator"], alice.Minimum);
        Assert.Equal(["Global Administrator", "Directory Readers"], alice.Held.Select(h => h.Role));   // every role, privileged first
        Assert.Contains(alice.Evidence, l => l.Change == "Add member to group");
        var other = rows.Single(x => x.PrincipalId == nina);
        Assert.Equal(RoleReportStatus.NotReviewed, other.Status);
        Assert.Empty(other.Minimum);
        Assert.Contains(rows.Single(x => x.PrincipalId == Erin).Held, h => h.How.StartsWith("eligible"));
        Assert.Equal(RoleReportStatus.Matches, rows.Single(x => x.PrincipalId == BreakGlass).Status);   // unused is right for it
        Assert.Equal(RoleReportStatus.Incomplete, rows.Single(x => x.PrincipalId == Erin).Status);      // is the eligibility still needed?
        Assert.DoesNotContain(rows, x => x.PrincipalId is SpPipeline or Gone);   // apps and deleted accounts aren't users
        // The verdicts are the Users view's.
        Assert.All(EntraLeastPrivilege.Review(report), x => Assert.Equal(x.Code == "LP-REDUCE", rows.Single(y => y.PrincipalId == x.PrincipalId).Status == RoleReportStatus.CanReduce));

        var html = EntraRoleReport.Render(report);
        Assert.Contains("<div class=\"min\">Groups Administrator</div>", html);
        Assert.Contains("&lt;b&gt;Nina&lt;/b&gt;", html);
        Assert.DoesNotContain("<b>Nina", html);
        Assert.DoesNotContain("src=", html);   // one file, opens offline
    }

    [Fact]
    public async Task The_role_report_never_names_a_minimum_it_cannot_back()
    {
        // Nobody's log read yet: roles are listed, no minimum.
        var report = await Live(new Estate(), readAudit: false);
        Assert.All(EntraRoleReport.Rows(report).Where(x => x.Held.Any(h => h.Privileged)), x => { Assert.Equal(RoleReportStatus.NotRead, x.Status); Assert.Empty(x.Minimum); });

        // The log was refused: the roles are still listed, and the report says why there is no minimum.
        report.Entra!.AuditRead = false;
        report.Entra.AuditNote = "The audit log was refused.";
        Assert.Contains(EntraRoleReport.Rows(report), x => x.PrincipalId == Alice && x.Status == RoleReportStatus.NotRead);
        Assert.Contains("The audit log was refused.", EntraRoleReport.Render(report));

        // A partial read is a lower bound, and an unmapped change means the roles found may not be enough.
        report = await Live(new Estate());
        var alice = report.Entra!.Activity.Single(a => a.PrincipalId == Alice);
        alice.Truncated = true;
        var row = EntraRoleReport.Rows(report).Single(x => x.PrincipalId == Alice);
        Assert.Equal(RoleReportStatus.Incomplete, row.Status);
        Assert.StartsWith("At least this", row.MinimumNote);
        alice.Truncated = false;
        alice.Activities = [.. alice.Activities, new ActivityCount { Category = "Other", Activity = "Something new", Count = 1 }];
        row = EntraRoleReport.Rows(report).Single(x => x.PrincipalId == Alice);
        Assert.Equal(RoleReportStatus.Incomplete, row.Status);
        Assert.StartsWith("At least this", row.MinimumNote);

        // Entra not scanned: a page that says so, not an error.
        report.Entra = null;
        Assert.Contains("Scan Entra first", EntraRoleReport.Render(report));
    }

    [Fact]
    public async Task A_log_with_nothing_older_than_a_week_says_it_may_only_keep_7_days()
    {
        var normal = await Live(new Estate());
        Assert.False(normal.Entra!.AuditLooksShort());
        Assert.Contains("in the last 30 days", normal.Findings.First(x => x.Code == "LP-REDUCE").Detail);

        var report = await Live(new Estate(auditAgeDays: 2));
        Assert.True(report.Entra!.AuditLooksShort());
        Assert.Contains("the last 7 days (the log's limit without Entra ID P1", report.Findings.First(x => x.Code == "LP-REDUCE").Detail);

        // Opened ten days later (a saved snapshot), it still says 7 days: the window is measured from the collection.
        var later = IdentitySnapshot.FromJson(new IdentitySnapshot { Access = report }.ToJson()).Access;
        later.Entra!.AuditSince = later.Entra.AuditSince!.Value;   // unchanged; only "now" moves
        Assert.True(later.Entra.AuditLooksShort());
        var shifted = new EntraReport { AuditDays = 30, AuditSince = DateTimeOffset.UtcNow.AddDays(-40),
            Activity = [new PrincipalActivity { OldestEntry = DateTimeOffset.UtcNow.AddDays(-17) }] };
        Assert.True(shifted.AuditLooksShort());   // collected 10 days ago, oldest entry 7 days before that
    }

    [Fact]
    public async Task Reading_the_audit_log_reports_progress()
    {
        var estate = new Estate();
        var handler = new Handler(estate);
        using var arm = new ArmClient(new User(), null, inner: handler);
        using var graph = new GraphClient(new User(), Tenant, inner: handler);
        var steps = new List<ScanProgress>();
        var d = new AccessDiscovery(arm, new GraphDirectory(graph), steps: new SyncProgress<ScanProgress>(steps.Add), entra: new EntraDiscovery(graph));
        await d.ReadAsync(await d.ResolveTargetsAsync(null, null, Tenant, default));
        Assert.Contains(steps, s => s.Detail == "Audit log: 0 of 8 role holders");
        Assert.Contains(steps, s => s.Detail == "Audit log: 7 of 8 role holders");
    }

    private sealed class SyncProgress<T>(Action<T> report) : IProgress<T> { public void Report(T value) => report(value); }

    [Fact]
    public async Task An_audit_log_that_cant_be_read_is_a_note_and_no_review()
    {
        var estate = new Estate();
        estate.Set("GET", EntraDiscovery.AuditPath(Alice, EntraDiscovery.DefaultAuditSince(DateTimeOffset.UtcNow, 30)), 403,
            """{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}""");
        var report = await Live(estate);
        Assert.False(report.Entra!.AuditRead);
        Assert.Contains(EntraDiscovery.AuditPermission, report.Entra.AuditNote);
        Assert.Empty(EntraLeastPrivilege.Review(report));
        Assert.DoesNotContain(report.Findings, x => x.Code.StartsWith("LP-"));
        Assert.True(report.Entra.ConditionalAccessRead);
    }

    [Fact]
    public async Task The_app_reads_one_persons_audit_log_when_they_are_selected()
    {
        // The scan reads no audit log: every privileged user is listed, not read yet, with nothing suggested.
        var report = await Live(new Estate(), readAudit: false);
        var e = report.Entra!;
        Assert.Null(e.AuditRead);
        Assert.Empty(e.Activity);
        Assert.Empty(EntraLeastPrivilege.Review(report));   // exports show only people who were read
        var rows = EntraLeastPrivilege.Review(report, includeUnread: true);
        var alice = rows.Single(x => x.PrincipalId == Alice);
        Assert.False(alice.Read);
        Assert.Null(alice.Code);
        Assert.Equal("Not read yet", alice.ActivityText);
        Assert.DoesNotContain(rows, x => x.PrincipalId is Carol or SpPipeline or Gone);
        Assert.DoesNotContain(report.Findings, x => x.Code.StartsWith("LP-"));
        Assert.True(AuditLookup.Needed(report, Alice));

        // Selecting Alice reads her log only: one GET, for the last 30 days from midnight UTC.
        var estate = new Estate();
        var handler = new Handler(estate);
        using var graph = new GraphClient(new User(), Tenant, inner: handler);
        var now = DateTimeOffset.UtcNow;
        var oldActivity = e.Activity;
        Assert.Null(await AuditLookup.ReadAsync(graph, report, Alice.ToUpperInvariant(), now));
        Assert.NotSame(oldActivity, e.Activity);   // replaced, not changed in place, so a view being built stays valid
        Assert.True(e.AuditRead);
        Assert.Equal(EntraDiscovery.DefaultAuditSince(now, 30), e.AuditSince);
        Assert.Equal(30, e.AuditDays);
        Assert.Equal(4, e.Activity.Single().Changes);
        Assert.False(AuditLookup.Needed(report, Alice));
        Assert.True(AuditLookup.Needed(report, Dave));
        rows = EntraLeastPrivilege.Review(report, includeUnread: true);
        Assert.Equal("LP-REDUCE", rows.Single(x => x.PrincipalId == Alice).Code);
        Assert.Equal("Groups Administrator", rows.Single(x => x.PrincipalId == Alice).NeededRoles);
        Assert.False(rows.Single(x => x.PrincipalId == Dave).Read);
        Assert.Contains(report.Findings, x => x.Code == "LP-REDUCE" && x.ResourceId == $"entra-lp/{Alice}");
        Assert.Single(EntraLeastPrivilege.Review(report));
        Assert.Contains("access-least-privilege.csv", AccessCsv.All(report).Select(x => x.Name));

        // A later refusal for one person is said for them; the people already read stay.
        estate.Set("GET", EntraDiscovery.AuditPath(Dave, e.AuditSince!.Value), 429, """{"error":{"code":"TooManyRequests","message":"Too many requests."}}""");
        var why = await AuditLookup.ReadAsync(graph, report, Dave, now);
        Assert.NotNull(why);
        Assert.True(e.AuditRead);
        Assert.Single(e.Activity);
    }

    [Fact]
    public async Task A_refused_audit_log_on_the_first_selection_turns_the_review_off_with_a_note()
    {
        var report = await Live(new Estate(), readAudit: false);
        var estate = new Estate();
        var now = DateTimeOffset.UtcNow;
        estate.Set("GET", EntraDiscovery.AuditPath(Alice, EntraDiscovery.DefaultAuditSince(now, 30)), 403,
            """{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}""");
        using var graph = new GraphClient(new User(), Tenant, inner: new Handler(estate));
        var why = await AuditLookup.ReadAsync(graph, report, Alice, now);
        Assert.Contains(EntraDiscovery.AuditPermission, why);
        Assert.False(report.Entra!.AuditRead);
        Assert.Equal(why, report.Entra.AuditNote);
        Assert.False(AuditLookup.Needed(report, Dave));
        Assert.Empty(EntraLeastPrivilege.Review(report, includeUnread: true));
    }

    /// <summary>Answers one path with 429 (Retry-After 0, so the retries are quick) and everything else from the estate.</summary>
    private sealed class ThrottleOne(Estate estate, string path) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (Uri.UnescapeDataString(request.RequestUri!.PathAndQuery) == Uri.UnescapeDataString(path))
            {
                var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Content = new StringContent("""{"error":{"code":"TooManyRequests","message":"Slow down."}}""") };
                r.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.Zero);
                return Task.FromResult(r);
            }
            var (status, body) = estate.Answer(request.Method.Method, request.RequestUri!.PathAndQuery);
            return Task.FromResult(new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    [Fact]
    public async Task An_on_demand_read_follows_every_page_and_says_why_it_stopped_early()
    {
        var now = DateTimeOffset.UtcNow;
        var alicePath = EntraDiscovery.AuditPath(Alice, EntraDiscovery.DefaultAuditSince(now, 30));

        // Every page, reported as it arrives.
        var report = await Live(new Estate(), readAudit: false);
        using (var graph = new GraphClient(new User(), Tenant, inner: new Handler(new Estate())))
        {
            var seen = new List<int>();
            Assert.Null(await AuditLookup.ReadAsync(graph, report, Alice, now, new AuditReadOptions { Progress = new SyncProgress<PrincipalActivity>(a => seen.Add(a.Entries)) }));
            Assert.Equal([5, 6], seen);
            var a = report.Entra!.Activity.Single();
            Assert.Equal(6, a.Entries);
            Assert.False(a.Truncated);
            Assert.Null(a.Stopped);
            Assert.Equal(PrincipalActivity.GraphSource, a.Source);
        }

        // The ceiling, and Stop: what was read is kept, as a lower bound.
        foreach (var (options, words) in new[] { (new AuditReadOptions { MaxEntries = 3 }, "Stopped at 3 entries"), (new AuditReadOptions { Stop = () => true }, "as you asked") })
        {
            report = await Live(new Estate(), readAudit: false);
            using var graph = new GraphClient(new User(), Tenant, inner: new Handler(new Estate()));
            var why = await AuditLookup.ReadAsync(graph, report, Alice, now, options);
            Assert.Contains(words, why);
            var a = report.Entra!.Activity.Single();
            Assert.True(a.Truncated);
            Assert.Equal(5, a.Entries);
            Assert.Equal(why, a.Stopped);
            // A partial read keeps the evidence it found but suggests no smaller role: the pages not read may need another.
            var row = EntraLeastPrivilege.Review(report).Single();
            Assert.Null(row.Code);
            Assert.Null(row.Risk);
            Assert.Equal("Groups Administrator", row.NeededRoles);
            Assert.Contains("Add member to group", EntraLeastPrivilege.EvidenceText(report.Entra, a));
            Assert.Contains("lower bound", row.Suggestion);
            Assert.Contains("No smaller role is suggested", row.Suggestion);
            Assert.DoesNotContain(report.Findings, f => f.Code is "LP-REDUCE" or "LP-UNUSED");
        }

        // Throttled on the second page: the first is kept and it says so.
        report = await Live(new Estate(), readAudit: false);
        using (var graph = new GraphClient(new User(), Tenant, inner: new ThrottleOne(new Estate(), alicePath + "&$skiptoken=a2")))
        {
            var why = await AuditLookup.ReadAsync(graph, report, Alice, now);
            Assert.Contains("throttled the read after 5 entries", why);
            Assert.True(report.Entra!.Activity.Single().Truncated);
            Assert.True(report.Entra.AuditRead);
        }
    }

    [Fact]
    public async Task A_partial_read_with_no_changes_does_not_say_the_role_went_unused()
    {
        var report = await Live(new Estate());
        var e = report.Entra!;
        var alice = e.Activity.Single(a => a.PrincipalId == Alice);
        alice.Activities = [];
        alice.Changes = 0;
        alice.LastChange = null;

        // Read to the end with no changes: the standing role went unused.
        Assert.Equal("LP-UNUSED", EntraLeastPrivilege.Review(report).Single(x => x.PrincipalId == Alice).Code);
        Assert.Contains(EntraLeastPrivilege.Analyze(report), f => f.Code == "LP-UNUSED" && f.ResourceId == $"entra-lp/{Alice}");

        // The same pages, but the read stopped early: no changes in what was read says nothing about the rest.
        alice.Truncated = true;
        alice.Stopped = "Stopped at 3 entries, the most read for one person, so the counts are a lower bound.";
        var row = EntraLeastPrivilege.Review(report).Single(x => x.PrincipalId == Alice);
        Assert.Null(row.Code);
        Assert.Null(row.Risk);
        Assert.Contains("wasn't read to the end", row.Suggestion);
        Assert.Contains("Stopped at 3 entries", row.Suggestion);
        Assert.DoesNotContain(EntraLeastPrivilege.Analyze(report), f => f.ResourceId == $"entra-lp/{Alice}");
    }

    /// <summary>A Log Analytics query API that answers one summary table and records what it was asked.</summary>
    private sealed class FakeLogAnalytics(string table) : HttpMessageHandler
    {
        public List<(string Method, string Path, string Body)> Calls { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls.Add((request.Method.Method, request.RequestUri!.AbsolutePath, request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct)));
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(table, Encoding.UTF8, "application/json") };
        }
    }

    [Fact]
    public async Task A_workspace_read_goes_back_90_days_with_one_read_only_query()
    {
        var report = await Live(new Estate(), readAudit: false);
        var when = DateTimeOffset.UtcNow.AddDays(-60).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
        var la = new FakeLogAnalytics($$$"""
            {"tables":[{"name":"PrimaryResult","columns":[{"name":"Category"},{"name":"OperationName"},{"name":"Result"},{"name":"LoggedByService"},{"name":"Entries"},{"name":"Last"},{"name":"Oldest"}],
             "rows":[["GroupManagement","Add member to group","success","Core Directory",120,"{{{when}}}","{{{when}}}"],
                     ["UserManagement","Update user","failure","Core Directory",3,"{{{when}}}","{{{when}}}"]]}]}
            """);
        var ws = new LogAnalyticsWorkspace("/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/sec", "sec-sentinel",
            "11111111-2222-3333-4444-555555555555", "s", 365, "Security", Tenant, Sentinel: true);
        using var client = new LogAnalyticsClient(new User(), Tenant, inner: la);
        var now = DateTimeOffset.UtcNow;
        Assert.Null(await AuditLookup.ReadAsync(client, ws, report, Alice, now));

        var call = Assert.Single(la.Calls);
        Assert.Equal("POST", call.Method);
        Assert.Equal("/v1/workspaces/11111111-2222-3333-4444-555555555555/query", call.Path);
        Assert.Contains("AuditLogs", call.Body);
        Assert.Contains(Alice, call.Body);
        var a = report.Entra!.Activity.Single();
        Assert.Equal("Log Analytics: sec-sentinel", a.Source);
        Assert.Equal(90, a.Days);
        Assert.Equal(EntraDiscovery.DefaultAuditSince(now, 90), a.Since);
        Assert.Equal(123, a.Entries);
        Assert.Equal(120, a.Changes);   // the failures don't count
        Assert.Contains("the last 90 days (Log Analytics: sec-sentinel)", report.Findings.Single(f => f.Code == "LP-REDUCE").Detail);
        // Read from the workspace, so switching back to Graph reads it again.
        Assert.True(AuditLookup.Needed(report, Alice, AuditSource.Graph));
        Assert.False(AuditLookup.Needed(report, Alice, AuditSource.Workspace));

        // A workspace that keeps 30 days is read for 30; the picker says where each one lives.
        report = await Live(new Estate(), readAudit: false);
        using var short_ = new LogAnalyticsClient(new User(), Tenant, inner: new FakeLogAnalytics("""{"tables":[{"name":"PrimaryResult","columns":[],"rows":[]}]}"""));
        Assert.Null(await AuditLookup.ReadAsync(short_, ws with { RetentionDays = 30 }, report, Alice, now));
        Assert.Equal(30, report.Entra!.Activity.Single().Days);
        Assert.Contains("sec-sentinel (Sentinel) · Security · tenant " + Tenant, ws.Label);
        var plain = ws with { Name = "app-logs", Sentinel = false };
        Assert.Same(ws, LogAnalyticsWorkspaces.Obvious([ws, plain]));
        Assert.Null(LogAnalyticsWorkspaces.Obvious([ws, ws with { Name = "sec-2" }]));   // two Sentinel workspaces: you choose
        Assert.Same(plain, LogAnalyticsWorkspaces.Obvious([plain]));
    }

    [Fact]
    public async Task A_partial_workspace_answer_keeps_its_evidence_but_suggests_no_smaller_role()
    {
        var when = DateTimeOffset.UtcNow.AddDays(-60).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
        const string columns = """[{"name":"Category"},{"name":"OperationName"},{"name":"Result"},{"name":"LoggedByService"},{"name":"Entries"},{"name":"Last"},{"name":"Oldest"}]""";
        var someRows = $$$"""[["GroupManagement","Add member to group","success","Core Directory",120,"{{{when}}}","{{{when}}}"]]""";
        // Azure Monitor's partial answer: HTTP 200 with the tables and an error object.
        const string partial = """
            ,"error":{"code":"PartialError","message":"There were some errors when processing your query.",
              "details":[{"code":"EngineError","message":"Something went wrong processing your query on the server.","innererror":{"code":"-2133196797","message":"Query result set has exceeded the internal data size limit 8388608"}}]}
            """;
        string Answer(string rows, bool isPartial) => $$"""{"tables":[{"name":"PrimaryResult","columns":{{columns}},"rows":{{rows}}}]{{(isPartial ? partial : "")}}}""";
        var ws = new LogAnalyticsWorkspace("/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/sec", "sec-sentinel",
            "11111111-2222-3333-4444-555555555555", "s", 365, "Security", Tenant, Sentinel: true);
        var now = DateTimeOffset.UtcNow;

        async Task<(AccessReport Report, string? Why)> Read(string body)
        {
            var report = await Live(new Estate(), readAudit: false);
            using var client = new LogAnalyticsClient(new User(), Tenant, inner: new FakeLogAnalytics(body));
            return (report, await AuditLookup.ReadAsync(client, ws, report, Alice, now));
        }

        // Complete answers still recommend when the evidence supports it.
        var (complete, why) = await Read(Answer("[]", false));
        Assert.Null(why);
        Assert.False(complete.Entra!.Activity.Single().Truncated);
        Assert.Equal("LP-UNUSED", EntraLeastPrivilege.Review(complete).Single(x => x.PrincipalId == Alice).Code);
        (complete, why) = await Read(Answer(someRows, false));
        Assert.Null(why);
        Assert.Contains(complete.Findings, f => f.Code == "LP-REDUCE" && f.ResourceId == $"entra-lp/{Alice}");

        // Partial with no rows: nothing read says nothing about the rest, so no LP-UNUSED.
        var (report, note) = await Read(Answer("[]", true));
        Assert.NotNull(note);
        Assert.Contains("PartialError", note);
        Assert.Contains("data size limit", note);
        var a = report.Entra!.Activity.Single();
        Assert.True(a.Truncated);
        Assert.Equal(note, a.Stopped);
        Assert.True(report.Entra.AuditRead);
        var row = EntraLeastPrivilege.Review(report).Single(x => x.PrincipalId == Alice);
        Assert.Null(row.Code);
        Assert.Contains("No smaller role is suggested", row.Suggestion);
        Assert.Contains("PartialError", row.Suggestion);
        Assert.DoesNotContain(report.Findings, f => f.Code is "LP-REDUCE" or "LP-UNUSED");

        // Partial with some rows: the observed changes are kept, but no LP-REDUCE.
        (report, note) = await Read(Answer(someRows, true));
        Assert.NotNull(note);
        a = report.Entra!.Activity.Single();
        Assert.True(a.Truncated);
        Assert.Equal(120, a.Changes);
        Assert.Contains("Add member to group", EntraLeastPrivilege.EvidenceText(report.Entra, a));
        row = EntraLeastPrivilege.Review(report).Single(x => x.PrincipalId == Alice);
        Assert.Null(row.Code);
        Assert.Equal("Groups Administrator", row.NeededRoles);
        Assert.Contains("lower bound", row.Suggestion);
        Assert.DoesNotContain(report.Findings, f => f.Code is "LP-REDUCE" or "LP-UNUSED");
    }

    [Theory]
    [InlineData("POST", "https://api.loganalytics.io/v1/workspaces/11111111-2222-3333-4444-555555555555/query", "{\"query\":\"AuditLogs | take 1\"}", true)]
    [InlineData("GET", "https://api.loganalytics.io/v1/workspaces/11111111-2222-3333-4444-555555555555/query", "{\"query\":\"AuditLogs | take 1\"}", false)]
    [InlineData("POST", "https://api.loganalytics.io/v1/workspaces/11111111-2222-3333-4444-555555555555/query", "{\"query\":\".drop table AuditLogs\"}", false)]
    [InlineData("POST", "https://api.loganalytics.io/v1/workspaces/11111111-2222-3333-4444-555555555555/query", "{\"query\":\"AuditLogs\\n.set-or-append T <| AuditLogs\"}", false)]
    [InlineData("POST", "https://api.loganalytics.io/v1/workspaces/11111111-2222-3333-4444-555555555555/query", "not json", false)]
    [InlineData("POST", "https://api.loganalytics.io/v1/workspaces/11111111-2222-3333-4444-555555555555/search", "{\"query\":\"AuditLogs\"}", false)]
    [InlineData("POST", "https://api.loganalytics.io/v1/workspaces/sec/query", "{\"query\":\"AuditLogs\"}", false)]
    [InlineData("POST", "https://example.com/v1/workspaces/11111111-2222-3333-4444-555555555555/query", "{\"query\":\"AuditLogs\"}", false)]
    [InlineData("DELETE", "https://api.loganalytics.io/v1/workspaces/11111111-2222-3333-4444-555555555555/query", "{\"query\":\"AuditLogs\"}", false)]
    public void Log_analytics_only_takes_read_only_queries(string method, string url, string body, bool allowed) =>
        Assert.Equal(allowed, LogAnalyticsReadOnlyGuard.IsAllowed(new HttpMethod(method), new Uri(url), body));

    [Fact]
    public async Task Every_identity_client_blocks_a_write_before_it_leaves()
    {
        // ARM: GET and named read-only POSTs only.
        Assert.False(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Put, "/subscriptions/s/providers/Microsoft.Authorization/roleAssignments/x"));
        Assert.False(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Delete, "/subscriptions/s/providers/Microsoft.Authorization/roleAssignments/x"));
        Assert.False(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Post, "/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/w/sharedKeys"));
        Assert.True(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Get, LogAnalyticsWorkspaces.Path("s")));
        Assert.True(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Get, LogAnalyticsWorkspaces.SentinelPath("/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/w").Split('?')[0]));
        // Graph: GET only, including every page of the audit log.
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Post, new Uri(GraphClient.Endpoint, "/v1.0/auditLogs/directoryAudits")));
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Patch, new Uri(GraphClient.Endpoint, "/v1.0/roleManagement/directory/roleAssignments/x")));
        Assert.True(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri(GraphClient.Endpoint, EntraDiscovery.AuditPath(Alice, DateTimeOffset.UtcNow) + "&$skiptoken=a2")));
        // Log Analytics: a control command is refused before it is sent.
        var la = new FakeLogAnalytics("{}");
        using var client = new LogAnalyticsClient(new User(), Tenant, inner: la);
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => client.QueryAsync("11111111-2222-3333-4444-555555555555", ".drop table AuditLogs", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow));
        Assert.Empty(la.Calls);
        Assert.Throws<ArgumentException>(() => AuditLookup.Kql("x' or 1==1 //", DateTimeOffset.UtcNow));
    }

    [Fact]
    public async Task Entra_is_scanned_for_the_tenant_without_a_subscription()
    {
        var handler = new Handler(new Estate());
        using var arm = new ArmClient(new User(), null, inner: handler);
        using var graph = new GraphClient(new User(), Tenant, inner: handler);
        var id = await AccessDiscovery.ScanAsync(arm, [], () => new GraphDirectory(graph), entra: () => new EntraDiscovery(graph) { ReadAudit = false }, entraTenant: Tenant);
        Assert.Empty(id.Access.Subscriptions);
        Assert.Empty(id.Access.Assignments);
        Assert.True(id.Access.Entra!.RolesRead);
        Assert.Equal(Tenant, id.Access.Entra.TenantId);
        Assert.Contains(Tenant, id.Meta.TenantIds);
        Assert.Contains(id.Access.Warnings, w => w.StartsWith("Tenant only"));
        Assert.Contains(EntraLeastPrivilege.Review(id.Access, includeUnread: true), x => x.PrincipalId == Alice);
    }

    [Fact]
    public async Task Each_scan_replaces_only_its_own_half_of_the_identity_snapshot()
    {
        var estate = new Estate();
        var handler = new Handler(estate);
        using var arm = new ArmClient(new User(), null, inner: handler);
        using var graph = new GraphClient(new User(), Tenant, inner: handler);
        var targets = await new AccessDiscovery(arm, null).ResolveTargetsAsync(null, null, Tenant, default);
        var resources = await AccessDiscovery.ScanAsync(arm, targets, () => new GraphDirectory(graph), entraTenant: Tenant);
        Assert.Null(resources.Access.Entra);
        Assert.NotNull(resources.Access.RbacScannedAt);
        Assert.Null(resources.Access.EntraScannedAt);
        resources.Access.Warnings.Add("a resource note");

        // Scan Entra into it: the resource half and its notes stay; Entra is added; findings cover both.
        var entra = await AccessDiscovery.ScanAsync(arm, [], () => new GraphDirectory(graph), entra: () => new EntraDiscovery(graph) { ReadAudit = false }, entraTenant: Tenant);
        var both = IdentityMerge.Merge(resources, entra, IdentityHalf.Entra);
        Assert.NotSame(resources, both);
        Assert.Null(resources.Access.Entra);   // the open snapshot isn't changed in place
        Assert.Equal(resources.Access.Assignments.Count, both.Access.Assignments.Count);
        Assert.Contains("a resource note", both.Access.Warnings);
        Assert.DoesNotContain(both.Access.Warnings, w => w.StartsWith("Tenant only"));
        Assert.True(both.Access.Entra!.RolesRead);
        Assert.Equal(resources.Access.RbacScannedAt, both.Access.RbacScannedAt);
        Assert.Equal(entra.Access.EntraScannedAt, both.Access.EntraScannedAt);
        Assert.Contains(both.Access.Findings, f => f.Code.StartsWith("ACC-"));
        Assert.Contains(both.Access.Findings, f => f.Code.StartsWith("ENTRA-"));
        Assert.True(both.Meta.TakenAt >= resources.Meta.TakenAt);
        Assert.Equal(both.Access.Principals.Count, both.Access.Principals.Select(p => p.Id.ToLowerInvariant()).Distinct().Count());

        // Rescan resources: Entra and its notes stay.
        both.Access.EntraWarnings.Add("an entra note");
        var again = IdentityMerge.Merge(both, await AccessDiscovery.ScanAsync(arm, targets[..1], () => new GraphDirectory(graph), entraTenant: Tenant), IdentityHalf.Resources);
        Assert.Single(again.Access.Subscriptions);
        Assert.NotNull(again.Access.Entra);
        Assert.Contains("an entra note", again.Access.EntraWarnings);
        Assert.DoesNotContain("a resource note", again.Access.Warnings);

        // A snapshot saved before the split kept its Entra notes in Warnings, with no Entra scan time.
        var legacy = IdentitySnapshot.FromJson(both.ToJson());
        legacy.Access.Entra!.PimNote = "PIM couldn't be read: Forbidden";
        legacy.Access.EntraWarnings = [];
        legacy.Access.EntraScannedAt = null;
        legacy.Access.Warnings = ["a resource note", .. legacy.Access.Entra.Notes()];
        Assert.Contains("PIM couldn't be read: Forbidden", legacy.Access.EntraNotes());
        Assert.DoesNotContain("PIM couldn't be read: Forbidden", legacy.Access.ResourceNotes());
        var kept = IdentityMerge.Merge(legacy, await AccessDiscovery.ScanAsync(arm, targets[..1], () => new GraphDirectory(graph), entraTenant: Tenant), IdentityHalf.Resources);
        Assert.Contains("PIM couldn't be read: Forbidden", kept.Access.EntraWarnings);
        Assert.Equal(legacy.Access.CollectedAt, kept.Access.EntraScannedAt);

        // Another tenant starts a new snapshot.
        var other = await AccessDiscovery.ScanAsync(arm, [], () => new GraphDirectory(graph), entra: () => new EntraDiscovery(graph) { ReadAudit = false }, entraTenant: "99999999-9999-9999-9999-999999999999");
        other.Meta.TenantIds = ["99999999-9999-9999-9999-999999999999"];
        other.Access.Entra!.TenantId = "99999999-9999-9999-9999-999999999999";
        Assert.Same(other, IdentityMerge.Merge(both, other, IdentityHalf.Entra));
    }

    [Fact]
    public async Task A_tenant_only_scan_without_a_tenant_uses_the_tokens_tenant()
    {
        var handler = new Handler(new Estate());
        using var arm = new ArmClient(new User(), null, inner: handler);
        using var graph = new GraphClient(new User(), null, inner: handler);
        var id = await AccessDiscovery.ScanAsync(arm, [], () => new GraphDirectory(graph), entra: () => new EntraDiscovery(graph) { ReadAudit = false });
        Assert.Equal(Tenant, id.Access.Entra!.TenantId);
        Assert.Equal([Tenant], id.Meta.TenantIds);
        Assert.Equal(Tenant, graph.TokenTenantId);
    }

    [Fact]
    public async Task A_management_group_scope_reads_every_subscription_under_it()
    {
        var estate = new Estate();
        estate.Set("GET", AccessDiscovery.ManagementGroupDescendantsPath("mg-prod"), 200, $$$"""
            {"value":[{"type":"Microsoft.Management/managementGroups","name":"mg-child","properties":{"displayName":"Child"}},
                      {"type":"Microsoft.Management/managementGroups/subscriptions","name":"{{{SubA}}}","properties":{"displayName":"sub-a"}},
                      {"type":"Microsoft.Management/managementGroups/subscriptions","name":"{{{SubC.ToUpperInvariant()}}}","properties":{"displayName":"sub-c"}}]}
            """);
        using var arm = new ArmClient(new User(), null, inner: new Handler(estate));
        var targets = await new AccessDiscovery(arm, null).ResolveManagementGroupAsync("mg-prod", Tenant, default);
        Assert.Equal([SubA, SubC], targets.Select(t => t.Id).Order(StringComparer.Ordinal).ToList());
        Assert.Contains(targets, t => t.Name == "sub-a");
    }

    [Fact]
    public void Least_privilege_maps_changes_to_the_narrowest_role()
    {
        Assert.Equal(EntraRoles.GroupsAdministrator, EntraLeastPrivilege.Needs("GroupManagement", "Add member to group"));
        Assert.Equal(EntraRoles.HelpdeskAdministrator, EntraLeastPrivilege.Needs("UserManagement", "Reset user password"));
        Assert.Equal(EntraRoles.ConditionalAccessAdministrator, EntraLeastPrivilege.Needs("Policy", "Update conditional access policy"));
        Assert.Equal(EntraRoles.BillingAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Set company information"));
        Assert.Null(EntraLeastPrivilege.Needs("Other", "Something new"));
        Assert.False(EntraDiscovery.IsAdminChange("User registered security info", "Authentication Methods"));
    }

    [Fact]
    public void A_read_is_mapped_by_its_name_never_by_its_category()
    {
        // Microsoft logs "Get tenant details" under Directory Management and Authorization; any member can read it.
        Assert.Equal(EntraRoles.NoAdminRole, EntraLeastPrivilege.Needs("DirectoryManagement", "Get tenant details"));
        Assert.Equal(EntraRoles.NoAdminRole, EntraLeastPrivilege.Needs("Authorization", "Get tenant details"));
        // A read that isn't listed may need a role: not mapped, never Global Administrator for its category.
        Assert.Equal(EntraRoles.NoAdminRole, EntraLeastPrivilege.Needs("DirectoryManagement", "Get tenant domains"));
        Assert.Null(EntraLeastPrivilege.Needs("DirectoryManagement", "List something"));
        // Changes are unchanged.
        Assert.Null(EntraLeastPrivilege.Needs("DirectoryManagement", "Update company settings")); // not documented: not mapped, never Global Administrator by category
        Assert.Equal("No admin role needed", new EntraReport().RoleName(EntraRoles.NoAdminRole));
    }

    [Fact]
    public void An_activity_several_roles_can_do_takes_a_role_already_needed_else_the_least_privileged()
    {
        static ActivityCount A(string c, string a) => new() { Category = c, Activity = a, Count = 1 };
        string? RoleOf(List<(ActivityCount Activity, string? Role)> r, string a) => r.Single(x => x.Activity.Activity == a).Role;

        // Alone: the least privileged role that can do it.
        var alone = EntraLeastPrivilege.Resolve([A("GroupManagement", "Add member to group")]);
        Assert.Equal(EntraRoles.GroupsAdministrator, RoleOf(alone, "Add member to group"));

        // With a change only User Administrator can make, User Administrator covers the group change too.
        var withUser = EntraLeastPrivilege.Resolve([A("GroupManagement", "Add member to group"), A("UserManagement", "Update user")]);
        Assert.Equal(EntraRoles.UserAdministrator, RoleOf(withUser, "Add member to group"));
        Assert.Equal(EntraRoles.UserAdministrator, RoleOf(withUser, "Update user"));

        // Security Administrator already needed for a policy change covers the Conditional Access change.
        var withSecurity = EntraLeastPrivilege.Resolve([A("Policy", "Update conditional access policy"), A("Policy", "Update policy")]);
        Assert.Equal(EntraRoles.SecurityAdministrator, RoleOf(withSecurity, "Update conditional access policy"));
        var caAlone = EntraLeastPrivilege.Resolve([A("Policy", "Update conditional access policy")]);
        Assert.Equal(EntraRoles.ConditionalAccessAdministrator, RoleOf(caAlone, "Update conditional access policy"));

        // The evidence groups them under the role chosen.
        var e = new EntraReport();
        var lines = EntraLeastPrivilege.EvidenceLines(e, new PrincipalActivity { PrincipalId = Bob, Activities = [A("GroupManagement", "Add member to group"), A("UserManagement", "Update user")] });
        Assert.All(lines, l => Assert.Equal("User Administrator", l.Role));
    }

    [Fact]
    public void Only_changes_to_someone_or_something_else_count()
    {
        const string me = "11111111-0000-4000-8000-000000000001";
        var items = JsonDocument.Parse($$$"""
            {"value":[
              {"category":"Authentication","activityDisplayName":"Validate user authentication","result":"success","loggedByService":"B2C","activityDateTime":"2026-11-20T10:00:00Z",
               "initiatedBy":{"user":{"id":"{{{me}}}"}},"targetResources":[]},
              {"category":"UserManagement","activityDisplayName":"Update user","result":"success","loggedByService":"Core Directory","activityDateTime":"2026-11-20T11:00:00Z",
               "initiatedBy":{"user":{"id":"{{{me}}}"}},"targetResources":[{"id":"{{{me.ToUpperInvariant()}}}","type":"User"}]},
              {"category":"UserManagement","activityDisplayName":"Update user","result":"success","loggedByService":"Core Directory","activityDateTime":"2026-11-21T11:00:00Z",
               "initiatedBy":{"user":{"id":"{{{me}}}"}},"targetResources":[{"id":"22222222-0000-4000-8000-000000000002","type":"User"}]},
              {"category":"GroupManagement","activityDisplayName":"Add member to group","result":"success","loggedByService":"Core Directory","activityDateTime":"2026-11-21T12:00:00Z",
               "onlySelf":true},
              {"category":"DirectoryManagement","activityDisplayName":"Validate user authentication","result":"success","loggedByService":"B2C","activityDateTime":"2026-11-22T12:00:00Z",
               "initiatedBy":{"user":{"id":"{{{me}}}"}},"targetResources":[{"id":null,"displayName":"00000000-0000-0000-0000-000000000000","type":"Other","modifiedProperties":[]}]},
              {"category":"DirectoryManagement","activityDisplayName":"Something with the zero id","result":"success","loggedByService":"B2C","activityDateTime":"2026-11-22T13:00:00Z",
               "initiatedBy":{"user":{"id":"{{{me}}}"}},"targetResources":[{"id":"00000000-0000-0000-0000-000000000000","type":"Other"}]}
            ]}
            """).RootElement.GetProperty("value").EnumerateArray().ToList();
        var a = EntraDiscovery.Summarise(me, items, false);
        Assert.Equal(6, a.Entries);   // every entry still says how far back the log goes
        Assert.Equal(1, a.Changes);   // only the update to someone else
        Assert.Equal("Update user", Assert.Single(a.Activities).Activity);

        var kql = AuditLookup.Kql(me, DateTimeOffset.UtcNow);
        Assert.Contains("OnlySelf", kql);
        Assert.Contains(me, kql);
        Assert.Contains("00000000-0000-0000-0000-000000000000", kql);
        Assert.False(ActivityTally.IsRealTarget(null));
        Assert.False(ActivityTally.IsRealTarget("00000000-0000-0000-0000-000000000000"));
        Assert.True(ActivityTally.IsRealTarget(me));
    }

    /// <summary>Every activity in Microsoft's audit log reference, run through the mapping.</summary>
    private static List<(string Service, string Category, string Activity, IReadOnlyList<string> Roles)> AllDocumentedActivities() =>
        File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Data", "entra-audit-activities.tsv"))
            .Where(l => l.Length > 0 && !l.StartsWith('#')).Select(l => l.Split('\t'))
            .Select(p => (p[0], p[1], p[2], EntraLeastPrivilege.Candidates(p[1].Replace(" ", ""), p[2]))).ToList();

    [Fact]
    public void Almost_every_documented_audit_activity_is_mapped()
    {
        var all = AllDocumentedActivities();
        Assert.True(all.Count > 1200, $"read {all.Count} activities");
        // Sign-in steps (category Authentication) are filtered out of the review; bulk "started" rows don't say their kind.
        var unmapped = all.Where(a => a.Roles.Count == 0 && a.Category != "Authentication" && !a.Activity.StartsWith("started (bulk)")).ToList();
        // What's left (88 on 2026-12-04) has no documented role: Microsoft Support access, labels, device configuration, Resource
        // policy, MFA data export, bulk downloads, partner and subscription events Microsoft logs itself. Lower the bound as more map.
        Assert.True(unmapped.Count <= 88, $"{unmapped.Count} unmapped:\n" + string.Join("\n", unmapped.Select(a => $"{a.Category}: {a.Activity}")));
    }

    [Fact]
    public void Global_Administrator_is_only_suggested_where_Microsoft_documents_it()
    {
        var ga = AllDocumentedActivities().Where(a => a.Roles.Contains(EntraRoles.GlobalAdministrator)).Select(a => a.Activity).Distinct().Order().ToList();
        Assert.All(ga, a => Assert.True(
            a.StartsWith("Directory ") || a.Contains("User Access Administrator") || a.Contains("CertBasedAuthConfiguration")
            || a.Contains("CertificateBasedAuthConfiguration") || a.Contains("CertificationBasedAuthConfiguration") || a.Contains("(bulk)"), a));
    }

    [Fact]
    public void Role_permissions_are_listed_with_their_access_model_tier()
    {
        Assert.Equal(EntraRolePermissions.ControlPlane, EntraRolePermissions.Classify("microsoft.directory/roleAssignments/allProperties/allTasks").Tier);
        Assert.Equal(EntraRolePermissions.Unclassified, EntraRolePermissions.Classify("microsoft.directory/somethingNew/read").Tier);
        var e = new EntraReport
        {
            Roles =
            [
                new EntraRoleDef { Id = EntraRoles.PrivilegedRoleAdministrator, TemplateId = EntraRoles.PrivilegedRoleAdministrator, DisplayName = "Privileged Role Administrator",
                    Actions = ["microsoft.directory/roleAssignments/allProperties/allTasks", "microsoft.directory/somethingNew/read"] },
                new EntraRoleDef { Id = EntraRoles.GroupsAdministrator, TemplateId = EntraRoles.GroupsAdministrator, DisplayName = "Groups Administrator",
                    Actions = ["microsoft.directory/groups/members/update"] },
            ],
        };
        var roles = EntraRolePermissions.ForPerson(e, [EntraRoles.PrivilegedRoleAdministrator], [EntraRoles.GroupsAdministrator, EntraRoles.NoAdminRole]);
        Assert.Equal(2, roles.Count); // "No admin role needed" isn't a role with permissions
        Assert.Equal("held", roles[0].Relation);
        Assert.Equal(EntraRolePermissions.ControlPlane, roles[0].HighestTier);
        Assert.Equal("microsoft.directory/roleAssignments/allProperties/allTasks", roles[0].Lines[0].Action); // most privileged first
        Assert.Equal("would need", roles[1].Relation);
        Assert.Contains("1 permission,", roles[1].Header);
    }

    [Fact]
    public void Feature_activities_map_to_their_least_privileged_role()
    {
        Assert.Equal(EntraRoles.DomainNameAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Add verified domain"));
        Assert.Equal(EntraRoles.DomainNameAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Set federation settings on domain"));
        Assert.Equal(EntraRoles.HybridIdentityAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Enable Desktop Sso for a specific domain"));
        Assert.Equal(EntraRoles.HybridIdentityAdministrator, EntraLeastPrivilege.Needs("KerberosDomain", "Update kerberos domain"));
        Assert.Equal(EntraRoles.ApplicationAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Enable application proxy"));
        Assert.Equal(EntraRoles.AuthenticationPolicyAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "POST Tenant.CreateBlockedUser"));
        Assert.Equal(EntraRoles.AuthenticationPolicyAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Enable password writeback for directory"));
        Assert.Equal(EntraRoles.OrganizationalBrandingAdministrator, EntraLeastPrivilege.Needs("CompanyBranding", "Update Branding Theme"));
        Assert.Equal(EntraRoles.B2CIefPolicyAdministrator, EntraLeastPrivilege.Needs("ResourceManagement", "Update custom policy"));
        Assert.Equal(EntraRoles.B2CIefKeysetAdministrator, EntraLeastPrivilege.Needs("KeyManagement", "Upload secret into policy key"));
        Assert.Equal(EntraRoles.ExternalIdUserFlowAdministrator, EntraLeastPrivilege.Needs("ResourceManagement", "Create user flow"));
        Assert.Equal(EntraRoles.ExternalIdUserFlowAttributeAdministrator, EntraLeastPrivilege.Needs("ResourceManagement", "Create user attribute"));
        Assert.Equal(EntraRoles.ExternalIdentityProviderAdministrator, EntraLeastPrivilege.Needs("ResourceManagement", "Create Identity Provider"));
        Assert.Equal(EntraRoles.GlobalReader, EntraLeastPrivilege.Needs("ResourceManagement", "Get user flows"));
        Assert.Equal(EntraRoles.AzureResourceRole, EntraLeastPrivilege.Needs("ResourceManagement", "Create or update a B2C directory resource"));
        Assert.Equal(EntraRoles.LifecycleWorkflowsAdministrator, EntraLeastPrivilege.Needs("WorkflowManagement", "Create workflow"));
        Assert.Equal(EntraRoles.GlobalSecureAccessAdministrator, EntraLeastPrivilege.Needs("PolicyManagement", "Update Forwarding Profile"));
        Assert.Equal(EntraRoles.PrivilegedAuthenticationAdministrator, EntraLeastPrivilege.Needs("PublicKeyInfrastructure", "Create PublicKeyInfrastructure"));
        Assert.Equal(EntraRoles.PrivilegedRoleAdministrator, EntraLeastPrivilege.Needs("PermissionGrantPolicy", "Add permission grant policy"));
        Assert.Equal(EntraRoles.SecurityAdministrator, EntraLeastPrivilege.Needs("MultiTenantOrg", "Create a MultiTenantOrg"));
        Assert.Equal(EntraRoles.IoTDeviceAdministrator, EntraLeastPrivilege.Needs("DeviceTemplate", "Add DeviceTemplate"));
        Assert.Equal(EntraRoles.CloudDeviceAdministrator, EntraLeastPrivilege.Needs("KeyManagement", "Read BitLocker key"));
        Assert.Equal(EntraRoles.AuthenticationPolicyAdministrator, EntraLeastPrivilege.Needs("ResourceManagement", "Update contract"));
        Assert.Equal(EntraRoles.NoAdminRole, EntraLeastPrivilege.Needs("RequestManagement", "Verified ID issuance requested"));
        // PIM: the same names map by where they were logged.
        Assert.Equal(EntraRoles.PrivilegedRoleAdministrator, EntraLeastPrivilege.Needs("RoleManagement", "Remove permanent direct role assignment"));
        Assert.Equal(EntraRoles.AzureResourceRole, EntraLeastPrivilege.Needs("ResourceManagement", "Remove permanent direct role assignment"));
        Assert.Equal(EntraRoles.NoAdminRole, EntraLeastPrivilege.Needs("RoleManagement", "Process request"));
        // Not documented: not mapped, never Global Administrator because of the category.
        Assert.Null(EntraLeastPrivilege.Needs("DirectoryManagement", "Set password policy"));
        Assert.Equal(EntraRoles.GlobalAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Directory scheduled for deletion (UserRequest)"));
    }

    [Fact]
    public void Activities_seen_unmapped_now_map_from_the_docs()
    {
        Assert.Equal([EntraRoles.ApplicationAdministrator], EntraLeastPrivilege.Candidates("ResourceManagement", "Add application SSL certificate"));
        Assert.Equal([EntraRoles.ApplicationAdministrator], EntraLeastPrivilege.Candidates("ResourceManagement", "Delete SSL binding"));
        Assert.Equal([EntraRoles.HybridIdentityAdministrator], EntraLeastPrivilege.Candidates("KerberosDomain", "Update kerberos domain"));
        Assert.Equal(EntraRoles.CloudApplicationAdministrator, EntraLeastPrivilege.Needs("ProvisioningManagement", "Update attribute mappings or scope"));
        Assert.Equal(EntraRoles.SecurityOperator, EntraLeastPrivilege.Needs("Other", "DismissRisk"));
        Assert.Equal([EntraRoles.SecurityAdministrator], EntraLeastPrivilege.Candidates("CrossTenantAccessSettings", "Update a partner cross-tenant access setting"));
        Assert.Equal(EntraRoles.SecurityOperator, EntraLeastPrivilege.Needs("Other", "ConfirmAccountSafe"));
        Assert.Equal(EntraRoles.GlobalReader, EntraLeastPrivilege.Needs("Authorization", "Get authenticationEventListeners"));
        Assert.Equal(EntraRoles.SecurityReader, EntraLeastPrivilege.Needs("ResourceManagement", "Get authentication flows policy"));
        Assert.Null(EntraLeastPrivilege.Needs("Authorization", "Get signInIdentifiers"));   // no documented role yet
        // PIM for Azure resources needs an Azure role, not an Entra one.
        Assert.Equal(EntraRoles.AzureResourceRole, EntraLeastPrivilege.Needs("ResourceManagement", "Add eligible member to role in PIM completed (timebound)"));
        Assert.Equal(EntraRoles.AzureResourceRole, EntraLeastPrivilege.Needs("ResourceManagement", "Onboarded resource to PIM"));
        Assert.Equal(EntraRoles.PrivilegedRoleAdministrator, EntraLeastPrivilege.Needs("RoleManagement", "Add eligible member to role in PIM completed (timebound)"));
        // "CreateBulkJob" is a bulk job: its kind decides, never Global Administrator for its category.
        Assert.True(BulkJobs.IsJob("CreateBulkJob"));
        Assert.Null(EntraLeastPrivilege.Needs("DirectoryManagement", "CreateBulkJob"));
        Assert.Equal(EntraRoles.UserAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "CreateBulkJob: Bulk invite users"));
        // A target type of "Directory" only says the job ran against the tenant: not a kind (seen as "CreateBulkJob: Directory").
        static System.Text.Json.JsonElement J(string json) => System.Text.Json.JsonDocument.Parse(json).RootElement;
        Assert.Equal("CreateBulkJob (kind not recorded)", BulkJobs.Name("CreateBulkJob", null, J("""[{"type":"Directory","displayName":null}]""")));
        // The newer bulk service records the job as modified properties.
        Assert.Equal("CreateBulkJob: Role assignments", BulkJobs.Name("CreateBulkJob", null,
            J("""[{"type":"Directory","modifiedProperties":[{"displayName":"JobType","newValue":"\"RoleAssignmentImport\""}]}]""")));
        Assert.Equal("CreateBulkJob: Download or export", BulkJobs.Name("CreateBulkJob", null,
            J("""[{"type":"Directory","modifiedProperties":[{"displayName":"OperationType","newValue":"\"ExportUsers\""}]}]""")));
        Assert.Equal(EntraRoles.PrivilegedRoleAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "CreateBulkJob: Role assignments"));
        // A CreateBulkJob whose kind isn't recorded isn't counted: its changes are logged one by one ("Add member to group").
        Assert.False(EntraDiscovery.IsAdminChange("CreateBulkJob (kind not recorded)", "AAD Management UX"));
        Assert.False(EntraDiscovery.IsAdminChange("CreateBulkJob: Directory", "AAD Management UX")); // as older scans named it
        Assert.True(EntraDiscovery.IsAdminChange("CreateBulkJob: Role assignments", "AAD Management UX"));
        Assert.True(EntraDiscovery.IsAdminChange("Add member to group", "Core Directory"));

        // A reader role is reused when the person already needs a role that covers the read.
        var r = EntraLeastPrivilege.Resolve([new ActivityCount { Category = "ApplicationManagement", Activity = "Update application", Count = 1 },
                                             new ActivityCount { Category = "Authorization", Activity = "Get authenticationEventListeners", Count = 1 }]);
        Assert.All(r, x => Assert.Equal(EntraRoles.ApplicationAdministrator, x.Role));
    }

    [Fact]
    public void The_same_activity_under_two_categories_is_one_entry()
    {
        var d = new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero);
        var merged = EntraLeastPrivilege.Merged(
        [
            new ActivityCount { Category = "DirectoryManagement", Activity = "Get tenant details", Count = 2, Last = d.AddDays(-1) },
            new ActivityCount { Category = "Authorization", Activity = "Get tenant details", Count = 3, Last = d },
            new ActivityCount { Category = "UserManagement", Activity = "Update user", Count = 1 },
        ]);
        Assert.Equal(2, merged.Count);
        Assert.Equal("Get tenant details", merged[0].Activity);
        Assert.Equal(5, merged[0].Count);
        Assert.Equal(d, merged[0].Last);

        // Through the tally a Graph read gives one entry too.
        var items = JsonDocument.Parse("""
            {"value":[
              {"category":"DirectoryManagement","activityDisplayName":"Get tenant details","result":"success","loggedByService":"B2C","activityDateTime":"2026-11-20T10:00:00Z"},
              {"category":"Authorization","activityDisplayName":"Get tenant details","result":"success","loggedByService":"B2C","activityDateTime":"2026-11-21T10:00:00Z"}
            ]}
            """).RootElement.GetProperty("value").EnumerateArray().ToList();
        var a = EntraDiscovery.Summarise("p1", items, false);
        Assert.Single(a.Activities);
        Assert.Equal(2, a.Activities[0].Count);

        // Evidence: one line, needing no admin role, after the roles and before what isn't mapped.
        var e = new EntraReport();
        var p = new PrincipalActivity
        {
            PrincipalId = Bob, Changes = 6,
            Activities =
            [
                new ActivityCount { Category = "Other", Activity = "Something new", Count = 1 },
                new ActivityCount { Category = "DirectoryManagement", Activity = "Get tenant details", Count = 2 },
                new ActivityCount { Category = "Authorization", Activity = "Get tenant details", Count = 2 },
                new ActivityCount { Category = "UserManagement", Activity = "Update user", Count = 1 },
            ],
        };
        var lines = EntraLeastPrivilege.EvidenceLines(e, p);
        Assert.Equal(["User Administrator", "No admin role needed", "Not mapped to one role"], lines.Select(x => x.Role).ToList());
        Assert.Equal("4", lines[1].Count);
    }

    [Fact]
    public void A_bulk_job_is_named_by_its_kind_and_needs_the_role_for_that_kind()
    {
        // Graph directoryAudits entries: the kind is in additionalDetails or targetResources, not the activity name.
        var items = JsonDocument.Parse("""
            {"value":[
              {"category":"DirectoryManagement","activityDisplayName":"Create bulk job","result":"success","loggedByService":"Core Directory","activityDateTime":"2026-11-20T10:00:00Z",
               "additionalDetails":[{"key":"JobId","value":"0b6e3c1a-3f1e-4a55-9c1d-1d2b3c4d5e6f"},{"key":"OperationType","value":"Bulk invite users"}],"targetResources":[]},
              {"category":"DirectoryManagement","activityDisplayName":"Create bulk job","result":"success","loggedByService":"Core Directory","activityDateTime":"2026-11-21T10:00:00Z",
               "additionalDetails":[],"targetResources":[{"id":"1b6e3c1a-3f1e-4a55-9c1d-1d2b3c4d5e6f","displayName":"Bulk import group members","type":"Other"}]},
              {"category":"DirectoryManagement","activityDisplayName":"Create bulk job","result":"success","loggedByService":"Core Directory","activityDateTime":"2026-11-22T10:00:00Z"},
              {"category":"UserManagement","activityDisplayName":"Download users - finished (bulk)","result":"success","loggedByService":"Microsoft Entra Management UX","activityDateTime":"2026-11-22T11:00:00Z"}
            ]}
            """).RootElement.GetProperty("value").EnumerateArray().ToList();
        var a = EntraDiscovery.Summarise("p1", items, false);
        Assert.Equal(3, a.Changes);   // the download only reads
        Assert.Contains(a.Activities, x => x.Activity == "Create bulk job: Bulk invite users");
        Assert.Contains(a.Activities, x => x.Activity == "Create bulk job: Group members");
        Assert.Contains(a.Activities, x => x.Activity == "Create bulk job (kind not recorded)");
        Assert.Equal(EntraRoles.UserAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Create bulk job: Bulk invite users"));
        Assert.Equal(EntraRoles.GroupsAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Create bulk job: Group members"));
        Assert.Equal(EntraRoles.UserAdministrator, EntraLeastPrivilege.Needs("UserManagement", "Bulk create users - finished (bulk)"));
        Assert.Equal(EntraRoles.GlobalAdministrator, EntraLeastPrivilege.Needs("DirectoryManagement", "Bulk upload hardware OATH tokens - finished (bulk)"));
        // Not Global Administrator just for being logged under DirectoryManagement.
        Assert.Null(EntraLeastPrivilege.Needs("DirectoryManagement", "Create bulk job (kind not recorded)"));
        // Access review "Bulk Approve decisions" isn't a bulk job.
        Assert.Equal(EntraRoles.SecurityAdministrator, EntraLeastPrivilege.Needs("Policy", "Bulk Approve decisions"));

        // A workspace row carries the same details as AdditionalDetails and TargetResources.
        Assert.Equal("Create bulk job: Bulk delete users", AuditLookup.WorkspaceActivity("Create bulk job", """[{"key":"OperationType","value":"Bulk delete users"}]""" + "\n[]"));
        Assert.Equal("Update user", AuditLookup.WorkspaceActivity("Update user", ""));
        // A target's name that isn't a kind (often a person's) never becomes the activity.
        Assert.Equal("Create bulk job (kind not recorded)", AuditLookup.WorkspaceActivity("Create bulk job", "[]\n" + """[{"displayName":"Jane Smith"}]"""));
        Assert.Contains("Detail", AuditLookup.Kql("0b6e3c1a-3f1e-4a55-9c1d-1d2b3c4d5e6f", DateTimeOffset.UtcNow));
    }

    [Fact]
    public async Task Tenants_the_sign_in_belongs_to_are_listed_for_scan_entra()
    {
        var estate = new Estate();
        estate.Set("GET", AzureTenants.Path, 200, $$$"""
            {"value":[{"tenantId":"{{{Tenant}}}","displayName":"Contoso","defaultDomain":"contoso.onmicrosoft.com"},
                      {"tenantId":"77777777-0000-4000-8000-000000000007","domains":["fabrikam.com"]},
                      {"tenantId":"{{{Tenant}}}","displayName":"Contoso again"}]}
            """);
        using var arm = new ArmClient(new User(), null, inner: new Handler(estate));
        var list = await AzureTenants.ListAsync(arm);
        Assert.Equal(2, list.Count);
        Assert.Equal("Contoso (contoso.onmicrosoft.com)", list[0].Label);
        Assert.Equal("fabrikam.com", list[1].Label);   // no display name: the domain
        Assert.True(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Get, "/tenants"));

        Assert.Equal(Tenant, AzureTenants.Normalize($" {Tenant.ToUpperInvariant()} "));
        Assert.Equal("contoso.onmicrosoft.com", AzureTenants.Normalize("Contoso.onmicrosoft.com"));
        Assert.Null(AzureTenants.Normalize("not a tenant"));
        Assert.Null(AzureTenants.Normalize("https://evil.example/x?y"));
    }

    [Fact]
    public void Least_privilege_shows_the_changes_behind_each_suggested_role()
    {
        var e = new EntraReport();
        var d1 = new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero);
        var a = new PrincipalActivity
        {
            PrincipalId = Bob, Changes = 19,
            Activities =
            [
                new ActivityCount { Category = "GroupManagement", Activity = "Add member to group", Count = 4, Last = d1.AddDays(-3) },
                new ActivityCount { Category = "UserManagement", Activity = "Update user", Count = 12, Last = d1 },
                new ActivityCount { Category = "UserManagement", Activity = "Reset user password", Count = 3, Last = d1.AddDays(-1) },
                new ActivityCount { Category = "Other", Activity = "Something new", Count = 1 },
            ],
        };
        var ev = EntraLeastPrivilege.Evidence(e, a);
        // User Administrator is needed for "Update user" and can also add group members and reset passwords, so it covers all three.
        Assert.Equal([EntraRoles.UserAdministrator, ""], ev.Select(x => x.RoleId).ToList());
        Assert.Equal("Update user ×12, Add member to group ×4, Reset user password ×3", ev[0].Changes);
        Assert.Contains("(last ", ev[0].Text);
        Assert.Equal("Not mapped to one role: Something new ×1", ev[1].Text);
        a.Truncated = true;
        Assert.Contains("Update user ×12+", EntraLeastPrivilege.EvidenceText(e, a));
    }

    // ---------- read-only guards ----------

    [Theory]
    [InlineData("GET", "/v1.0/users?$filter=id in ('x')", true)]
    [InlineData("GET", "/v1.0/servicePrincipals?$filter=id in ('x')", true)]
    [InlineData("GET", "/v1.0/roleManagement/directory/roleAssignments", true)]
    [InlineData("GET", "/v1.0/identity/conditionalAccess/policies", true)]
    [InlineData("GET", "/v1.0/auditLogs/directoryAudits", true)]
    [InlineData("GET", "/v1.0/reports/authenticationMethods/userRegistrationDetails", true)]
    [InlineData("GET", "/v1.0/policies/authenticationMethodsPolicy", true)]
    [InlineData("PATCH", "/v1.0/policies/authenticationMethodsPolicy", false)]
    [InlineData("GET", "/v1.0/reports/authenticationMethods/usersRegisteredByMethod", false)]
    [InlineData("POST", "/v1.0/directoryObjects/getByIds", false)]
    [InlineData("PATCH", "/v1.0/users/x", false)]
    [InlineData("DELETE", "/v1.0/groups/x", false)]
    [InlineData("GET", "/v1.0/applications/x", false)]
    [InlineData("GET", "/v1.0/servicePrincipals/x/passwordCredentials", false)]
    [InlineData("GET", "/v1.0/users/x/authentication/methods", false)]
    public void Graph_guard_allows_only_directory_reads(string method, string path, bool allowed) =>
        Assert.Equal(allowed, GraphReadOnlyGuard.IsAllowed(new HttpMethod(method), new Uri(GraphClient.Endpoint, path)));

    [Fact]
    public async Task Graph_refuses_app_tokens_and_records_the_granted_scopes()
    {
        using var app = new GraphClient(new User(app: true), inner: new Handler(new Estate()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => app.GetAllAsync("/v1.0/users?$filter=id in ('x')"));
        var estate = new Estate();
        estate.Set("GET", $"/v1.0/users?$filter=id in ('{Alice}')&$select=id", 200, $"{{\"value\":[{{\"id\":\"{Alice}\"}}]}}");
        using var user = new GraphClient(new User(), inner: new Handler(estate));
        Assert.Single(await user.GetAllAsync($"/v1.0/users?$filter=id in ('{Alice}')&$select=id"));
        Assert.Contains("User.Read.All", user.GrantedScopes);
    }

    // ---------- outputs ----------

    [Fact]
    public async Task Identity_csv_and_html_carry_access_and_round_trip()
    {
        var snap = new IdentitySnapshot { Access = await Live(new Estate()) };

        var csv = AccessCsv.Assignments(snap.Access);
        Assert.Contains("Bob (bob_fabrikam.example#EXT#@contoso.example)", csv);
        Assert.Contains("Inherited from the tenant root", csv);
        Assert.Contains("PIM eligible", csv);
        var html = AccessHtml.Render(snap.Access);
        Assert.Contains("<title>Access report</title>", html);
        Assert.Contains("Platform Ops", html);
        Assert.DoesNotContain("<script src", html);   // self-contained

        // An identity snapshot round-trips with its access data.
        var back = IdentitySnapshot.FromJson(snap.ToJson());
        Assert.Equal("identity", back.Kind);
        Assert.Equal(snap.Access.Assignments.Count, back.Access.Assignments.Count);
        Assert.Equal(snap.Access.Findings.Count, back.Access.Findings.Count);
    }

    [Fact]
    public async Task Tenant_settings_and_privileged_apps_are_flagged()
    {
        var r = await Live(new Estate());
        var e = r.Entra!;
        Assert.True(e.TenantSettings!.AnyAppConsent);
        Assert.Equal("limited", e.TenantSettings.GuestAccessText);
        Assert.True(e.AppPermissionsRead);
        var grant = Assert.Single(e.AppPermissions);   // Mail.Read isn't on the high-risk list
        Assert.Equal("RoleManagement.ReadWrite.Directory", grant.Permission);
        Assert.Equal(["carol@contoso.example (enterprise app)", "bob@fabrikam.example (app registration)"],
            e.AppOwners.Select(o => $"{o.OwnerName} ({o.Of})").OrderBy(x => x.Contains("registration")));

        var codes = r.Findings.Select(f => f.Code).ToList();
        Assert.Contains("ENTRA-USER-CONSENT", codes);
        Assert.Contains("ENTRA-GUEST-INVITE", codes);
        Assert.Contains("ENTRA-USERS-CREATE-APPS", codes);
        Assert.DoesNotContain("ENTRA-GUEST-ACCESS", codes);
        var app = Assert.Single(r.Findings, f => f.Code == "ENTRA-APP-PRIVILEGED");
        Assert.Equal(Severity.High, app.Severity);
        Assert.Contains("carol@contoso.example", app.Detail);
        Assert.Contains("bob@fabrikam.example", app.Detail);
        Assert.True(AccessAnalyzer.IsEntraCode(app.Code));
    }

    [Fact]
    public async Task People_inside_groups_with_roles_are_read_and_guests_flagged()
    {
        var r = await Live(new Estate());
        Assert.Equal([GrpPlatform, GrpOps], r.GroupMembersRead.Order(StringComparer.Ordinal));
        // Both pages; the nested group and the device aren't people.
        Assert.Equal([Dave, SpReader], r.MembersOf(GrpPlatform).Select(m => m.Id));
        Assert.Equal(PrincipalKind.ServicePrincipal, r.MembersOf(GrpPlatform.ToUpperInvariant())[1].Kind);
        var gus = Assert.Single(r.MembersOf(GrpOps));
        Assert.True(gus.Guest);
        Assert.Equal("gus_fabrikam.example#EXT#@contoso.example", gus.Label);
        Assert.Null(r.GroupMembersNote);

        var f = Assert.Single(r.Findings, x => x.Code == "ACC-GROUP-GUEST");
        Assert.Equal(Severity.High, f.Severity);
        Assert.Contains("grp-ops", f.Detail);
        Assert.Contains("gus_fabrikam.example#EXT#@contoso.example", f.Detail);
        Assert.False(AccessAnalyzer.IsEntraCode(f.Code));

        // A refusal stops the reads and says so, without losing the scan.
        var refused = new Estate();
        refused.Set("GET", GraphDirectory.MembersPath(GrpOps), 403, """{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}""");
        var r2 = await Live(refused);
        Assert.Equal([GrpPlatform], r2.GroupMembersRead);   // read before the refusal; grp-ops never was
        Assert.Contains("can't read group members", r2.GroupMembersNote);
        Assert.Contains(r2.Warnings, w => w.Contains("can't read group members"));
        Assert.DoesNotContain(r2.Findings, x => x.Code == "ACC-GROUP-GUEST");

        // The read is a GET the guard allows, and selects only these fields.
        Assert.True(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri(GraphClient.Endpoint, GraphDirectory.MembersPath(GrpOps))));
        Assert.DoesNotContain("Credentials", GraphDirectory.MemberSelect, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task People_in_a_group_with_an_Entra_role_get_least_privilege_and_PIM_for_Groups_eligibility()
    {
        var estate = new Estate();
        estate.GroupsInEntra();
        var r = await Live(estate);

        // Members now, then who can activate a membership: Fiona herself, and everyone in grp-oncall. Ownership isn't membership.
        Assert.Equal([GrpOps, GrpPlatform], r.GroupEligibleRead);   // the group with an Entra role first
        var ops = r.MembersOf(GrpOps);
        Assert.Equal([Gus, Fiona, Hank, Ivy], ops.Select(m => m.Id));
        Assert.False(ops[0].Eligible);
        Assert.All(ops.Skip(1), m => Assert.True(m.Eligible));
        Assert.Equal(new DateTimeOffset(2027, 3, 31, 0, 0, 0, TimeSpan.Zero), ops[1].EligibleUntil);
        Assert.Equal("grp-oncall", ops[2].Through);
        Assert.DoesNotContain(ops, m => m.Id == Alice);
        Assert.Null(r.GroupEligibleNote);
        Assert.Equal("Group (1 member, 3 eligible)", AccessAnalyzer.WithMembers(r, GrpOps, "Group"));

        // The drill-in's member list: members, then eligible, then disabled.
        var lines = GroupMemberLines.For(r, GrpOps);
        Assert.Equal(["Gus (gus_fabrikam.example#EXT#@contoso.example)", "Fiona (fiona@contoso.example)", "Hank (hank@contoso.example)", "Ivy (ivy@contoso.example)"], lines.Select(x => x.Name));
        Assert.Equal("Member", lines[0].Status);
        Assert.StartsWith("Eligible (PIM for Groups) until ", lines[1].Status);
        Assert.Equal("Eligible (PIM for Groups)", lines[2].Status);
        Assert.Equal("Disabled (eligible, doesn't count)", lines[3].Status);
        Assert.Equal("Guest user", lines[0].Kind);
        Assert.Equal("grp-oncall", lines[2].Through);
        Assert.Contains("1 member (nested groups included), 2 eligible through PIM for Groups, 1 disabled", GroupMemberLines.Header(r, GrpOps));

        // Their audit log is read too (not Ivy's: she can't sign in), and they're in the least-privilege review.
        var e = r.Entra!;
        Assert.True(e.AuditRead);
        Assert.Contains(e.Activity, a => a.PrincipalId == Gus);
        Assert.Contains(e.Activity, a => a.PrincipalId == Fiona);
        Assert.Contains(e.Activity, a => a.PrincipalId == Hank);
        Assert.DoesNotContain(e.Activity, a => a.PrincipalId == Ivy);
        var rows = EntraLeastPrivilege.Review(r);
        var gus = Assert.Single(rows, x => x.PrincipalId == Gus);
        Assert.Equal("User Administrator (via grp-ops)", gus.HeldRoles);
        Assert.Equal("Guest user", gus.PrincipalKind);
        Assert.True(gus.Standing);
        Assert.Equal("The roles they hold match the changes they made.", gus.Suggestion);
        var fiona = Assert.Single(rows, x => x.PrincipalId == Fiona);
        Assert.Equal("User Administrator (eligible, via grp-ops)", fiona.HeldRoles);
        Assert.False(fiona.Standing);
        Assert.Equal("LP-REDUCE", fiona.Code);
        Assert.Contains("They hold it through grp-ops, so the change is to their membership or PIM for Groups eligibility", fiona.Suggestion);
        var hank = Assert.Single(rows, x => x.PrincipalId == Hank);
        Assert.Contains("while eligible", hank.Suggestion);
        Assert.Null(hank.Code);
        Assert.DoesNotContain(rows, x => x.PrincipalId == Ivy || x.PrincipalId == GrpOps);
        Assert.Contains(r.Findings, f => f.Code == "LP-REDUCE" && f.ResourceId == $"entra-lp/{Fiona}");

        // The app lists everyone who holds a privileged role through a group before their log is read.
        Assert.Contains(EntraLeastPrivilege.Review(r, includeUnread: true), x => x.PrincipalId == Gus);

        // Every new read is a GET the guard allows, with $select.
        Assert.True(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri(GraphClient.Endpoint, GraphDirectory.EligiblePath(GrpOps))));
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Post, new Uri(GraphClient.Endpoint, GraphDirectory.EligiblePath(GrpOps))));
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri(GraphClient.Endpoint, "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests")));
    }

    [Fact]
    public async Task PIM_for_Groups_refused_to_the_Azure_CLI_is_read_through_Graph_Command_Line_Tools_only_where_consented()
    {
        // Not consented: members are still read; eligibility isn't, and the note says how to get it.
        var main = PimEstate(consented: false);
        main.GroupsInEntra(eligibleStatus: 403);
        var (refused, _) = await LivePim(main, null);
        Assert.Equal([GrpOps], refused.GroupMembersRead);
        Assert.Empty(refused.GroupEligibleRead);
        Assert.DoesNotContain(refused.GroupMembers, m => m.Eligible);
        Assert.Equal(GraphDirectory.EligibleNoGrantNote, refused.GroupEligibleNote);
        Assert.Contains(GraphDirectory.EligibleNoGrantNote, refused.Warnings);

        // Consented to PrivilegedEligibilitySchedule.Read.AzureADGroup: Graph Command Line Tools asks for exactly that, read-only.
        var consented = PimEstate(consented: true);
        consented.GroupsInEntra(eligibleStatus: 403);
        consented.Set("GET", PimAccess.GrantsPath(GraphToolsSp), 200,
            $$$"""{"value":[{"clientId":"{{{GraphToolsSp}}}","consentType":"AllPrincipals","resourceId":"{{{GraphSp}}}","scope":"User.Read RoleEligibilitySchedule.Read.Directory PrivilegedEligibilitySchedule.Read.AzureADGroup PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup"}]}""");
        var tools = new Estate();
        tools.GroupsInEntra();
        var (r, asked) = await LivePim(consented, tools);
        Assert.Contains(asked, s => s.SequenceEqual(["PrivilegedEligibilitySchedule.Read.AzureADGroup"]));
        Assert.DoesNotContain(asked, s => s.Any(x => x.Contains("ReadWrite", StringComparison.Ordinal)));
        Assert.Equal(PimAccess.GraphToolsName, r.GroupEligibleVia);
        Assert.Equal([GrpOps], r.GroupEligibleRead);
        Assert.Equal([Gus, Fiona, Hank, Ivy], r.MembersOf(GrpOps).Select(m => m.Id));
        Assert.Null(r.GroupEligibleNote);

        // No licence: said plainly, no second sign-in.
        var noLicence = PimEstate(consented: true);
        noLicence.GroupsInEntra();
        noLicence.Set("GET", GraphDirectory.EligiblePath(GrpOps), 400, """{"error":{"code":"AadPremiumLicenseRequired","message":"Microsoft Entra ID P2 or Governance is required."}}""");
        var (nl, nlAsked) = await LivePim(noLicence, null);
        Assert.Equal(GraphDirectory.EligibleLicenceNote, nl.GroupEligibleNote);
        Assert.DoesNotContain(nlAsked, s => s.Contains("PrivilegedEligibilitySchedule.Read.AzureADGroup"));
    }

    [Fact]
    public void More_groups_than_the_cap_read_those_with_an_Entra_role_first()
    {
        var ids = Enumerable.Range(0, GraphDirectory.MaxGroups + 20).Select(i => $"{i:x8}-0000-4000-8000-000000000000").ToList();
        var entra = new[] { ids[^1], ids[^2] };
        var order = GraphDirectory.GroupsToRead(ids.Select(x => x.ToUpperInvariant()).Append("not-a-guid"), entra);
        Assert.Equal(ids.Count, order.Count);
        Assert.Equal([ids[^2], ids[^1]], order.Take(2));   // Entra-role groups first, ordinal
        Assert.Equal(ids[0], order[2]);
        Assert.True(GraphDirectory.MaxGroups >= 500);
        Assert.Contains("500 of the 520 groups", GraphDirectory.CapNote(ids.Count));
    }

    [Fact]
    public async Task Group_members_are_read_a_few_at_a_time_and_keep_their_order()
    {
        // 30 groups with a role, each answering after a short wait: read in parallel, but listed as if one at a time.
        var estate = new Estate();
        var groups = Enumerable.Range(0, 30).Select(i => $"9{i:x7}-0000-4000-8000-000000000000").ToList();
        foreach (var g in groups)
        {
            estate.Set("GET", GraphDirectory.MembersPath(g), 200, $$$"""{"value":[{"@odata.type":"#microsoft.graph.user","id":"{{{g.Replace("9", "8")}}}","displayName":"u","accountEnabled":true}]}""");
            estate.Set("GET", GraphDirectory.EligiblePath(g), 200, """{"value":[]}""");
        }
        var handler = new Slow(new Handler(estate));
        using var graph = new GraphClient(new User(), Tenant, inner: handler);
        var progress = new List<int>();
        var result = await new GraphDirectory(graph).MembersAsync(groups, null, new SyncProgress(p => { lock (progress) progress.Add(p.Done); }), default);
        Assert.Equal(groups, result.Read);
        Assert.Equal(groups, result.Members.Select(m => m.GroupId));
        Assert.Equal(groups, result.EligibleRead);
        Assert.InRange(handler.MaxInFlight, 2, GraphDirectory.Concurrency);
        Assert.Equal(60, progress.Max());
    }

    private sealed class SyncProgress(Action<(int Done, int Total)> report) : IProgress<(int Done, int Total)>
    {
        public void Report((int Done, int Total) value) => report(value);
    }

    private sealed class Slow(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        private int _inFlight;
        public int MaxInFlight;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var now = Interlocked.Increment(ref _inFlight);
            lock (this) MaxInFlight = Math.Max(MaxInFlight, now);
            try { await Task.Delay(20, ct); return await base.SendAsync(request, ct); }
            finally { Interlocked.Decrement(ref _inFlight); }
        }
    }

    [Fact]
    public async Task Deny_assignments_are_read_and_shown_where_they_apply()
    {
        var r = await Live(new Estate());
        var d = Assert.Single(r.DenyAssignments);
        Assert.Equal("Denied by managed app", d.Name);
        Assert.Equal(["*/write", "*/delete"], d.Actions);
        Assert.Equal([SpPipeline], d.ExcludePrincipals);
        Assert.True(d.IsSystemProtected);
        Assert.Equal("Everyone except 1 principal is denied */write, */delete (but not Microsoft.Network/networkSecurityGroups/join/action)", d.Summary);

        var scopes = new AccessScopes(r);
        var rg = $"/subscriptions/{SubA}/resourceGroups/rg-app";
        Assert.Single(scopes.Denies(rg));
        Assert.Single(scopes.Denies(rg + "/providers/Microsoft.Storage/storageAccounts/stapp"));   // applies below
        Assert.Empty(scopes.Denies($"/subscriptions/{SubA}"));                                       // not above
        Assert.Empty(scopes.Denies($"/subscriptions/{SubA}/resourceGroups/rg-ops"));
        Assert.Contains("1 deny assignment also applies here", AccessScopes.DenyText(scopes.Denies(rg)));
        d.DoNotApplyToChildScopes = true;
        Assert.Empty(scopes.Denies(rg + "/providers/Microsoft.Storage/storageAccounts/stapp"));

        Assert.DoesNotContain(r.Warnings, w => w.Contains("Deny assignments"));
        Assert.Equal([SubA], d.SubscriptionIds);
        Assert.StartsWith(" A deny assignment applies here: ", AccessScopes.DenyText(scopes.Denies(rg), hasAccess: false));

        // A collection made before deny assignments were read (manifest without denyAssignments) doesn't ask for them.
        var old = await Live(new Estate(), readDenies: false);
        Assert.Empty(old.DenyAssignments);
        Assert.DoesNotContain(old.Warnings, w => w.Contains("Deny assignments"));
    }

    [Fact]
    public void A_deny_assignment_at_a_management_group_applies_to_the_subscriptions_below_it()
    {
        var mg = "/providers/Microsoft.Management/managementGroups/mg-platform";
        var r = new AccessReport
        {
            DenyAssignments =
            [
                new DenyAssignment { Id = mg + "/providers/Microsoft.Authorization/denyAssignments/stack", Name = "Deployment stack deny", Scope = mg,
                    Actions = ["*/delete"], Principals = [DenyAssignment.Everyone], SubscriptionIds = [SubA] },
                new DenyAssignment { Id = mg + "/providers/Microsoft.Authorization/denyAssignments/here", Name = "Only at the MG", Scope = mg,
                    Actions = ["*/write"], Principals = [DenyAssignment.Everyone], SubscriptionIds = [SubA], DoNotApplyToChildScopes = true },
            ],
        };
        var scopes = new AccessScopes(r);
        Assert.Equal(["Deployment stack deny"], scopes.Denies($"/subscriptions/{SubA}").Select(d => d.Name));
        Assert.Equal(["Deployment stack deny"], scopes.Denies($"/subscriptions/{SubA}/resourceGroups/rg-app/providers/Microsoft.Storage/storageAccounts/stapp").Select(d => d.Name));
        Assert.Empty(scopes.Denies($"/subscriptions/{SubC}"));   // not below that management group
        Assert.Equal(2, scopes.Denies(mg).Count);
    }

    [Fact]
    public void A_role_given_to_a_group_counts_the_people_in_it()
    {
        const string Group = "a7700000-0000-4000-8000-000000000077";
        var e = new EntraReport
        {
            RolesRead = true,
            Roles = [new EntraRoleDef { Id = EntraRoles.GlobalAdministrator, TemplateId = EntraRoles.GlobalAdministrator, DisplayName = "Global Administrator", IsPrivileged = true }],
            Assignments = [new EntraAssignment { Id = "ea-grp", RoleDefinitionId = EntraRoles.GlobalAdministrator, RoleName = "Global Administrator", PrincipalId = Group, PrincipalType = "Group" },
                           new EntraAssignment { Id = "ea-alice", RoleDefinitionId = EntraRoles.GlobalAdministrator, RoleName = "Global Administrator", PrincipalId = Alice, PrincipalType = "User" }],
        };
        var r = new AccessReport
        {
            Entra = e, DirectoryRead = true,
            Principals = [new DirectoryPrincipal { Id = Group, DisplayName = "grp-admins", Kind = PrincipalKind.Group }, new DirectoryPrincipal { Id = Alice, DisplayName = "alice", Kind = PrincipalKind.User }],
            GroupMembersRead = [Group],
            GroupMembers = [.. new[] { Alice, Bob, Carol, Dave, Erin }.Select((id, i) => new GroupMember { GroupId = Group, Id = id, DisplayName = $"u{i}", Kind = PrincipalKind.User, Guest = id == Bob }),
                            new GroupMember { GroupId = Group, Id = SpPipeline, DisplayName = "sp-pipeline", Kind = PrincipalKind.ServicePrincipal }],
        };
        var findings = EntraAnalyzer.Analyze(r);
        // Alice directly and through the group counts once: six holders, more than five.
        Assert.Contains("6 Global Administrators", Assert.Single(findings, f => f.Code == "ENTRA-GA-COUNT").Title);
        Assert.Equal(Severity.High, Assert.Single(findings, f => f.Code == "ENTRA-GROUP-GUEST").Severity);
        Assert.Equal(Severity.High, Assert.Single(findings, f => f.Code == "ENTRA-GROUP-SP").Severity);   // Global Administrator can take over the tenant
        Assert.Contains("6 members", Assert.Single(findings, f => f.Code == "ENTRA-STANDING-PRIV" && f.ResourceId == "ea-grp").Detail);

        // Disabled members can't sign in: the guest and one more are disabled, so no guest finding and four holders.
        foreach (var m in r.GroupMembers.Where(m => m.Id == Bob || m.Id == Carol)) m.Enabled = false;
        var withDisabled = EntraAnalyzer.Analyze(r);
        Assert.DoesNotContain(withDisabled, f => f.Code is "ENTRA-GA-COUNT" or "ENTRA-GROUP-GUEST");
        Assert.Equal(4, AccessAnalyzer.Holders(r, Group).Count());

        // Without the members read, the group counts as one holder.
        r.GroupMembers = []; r.GroupMembersRead = [];
        Assert.DoesNotContain(EntraAnalyzer.Analyze(r), f => f.Code is "ENTRA-GA-COUNT" or "ENTRA-GROUP-GUEST");
    }

    [Fact]
    public void Graph_guard_allows_owner_lists_but_never_credentials()
    {
        Assert.True(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri("https://graph.microsoft.com" + EntraTenant.Fill(EntraTenant.ApplicationOwnersTemplate, SpPipeline))));
        Assert.True(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri("https://graph.microsoft.com" + EntraTenant.Fill(EntraTenant.AssignedToTemplate, SpPipeline))));
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri($"https://graph.microsoft.com/v1.0/applications/{SpPipeline}/passwordCredentials")));
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri($"https://graph.microsoft.com/v1.0/applications/{SpPipeline}")));
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri("https://graph.microsoft.com/v1.0/applications")));   // no $select: would carry credential metadata
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri($"https://graph.microsoft.com/v1.0/applications/{SpPipeline}/owners")));
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Post, new Uri($"https://graph.microsoft.com/v1.0/applications/{SpPipeline}/addPassword")));
        // The query is checked too: a $select (escaped or not) can't name credential properties.
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri("https://graph.microsoft.com/v1.0/applications?$select=id,keyCredentials,passwordCredentials")));
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri("https://graph.microsoft.com/v1.0/servicePrincipals?$filter=id in ('x')&$select=id,passwordCredentials")));
        Assert.False(GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri("https://graph.microsoft.com/v1.0/servicePrincipals?%24select=id%2CkeyCredentials")));
    }

    [Theory]
    [InlineData("RoleAssignmentSchedule.ReadWrite.Directory", true)]
    [InlineData("RoleEligibilitySchedule.ReadWrite.Directory", true)]
    [InlineData("Policy.ReadWrite.PermissionGrant", true)]
    [InlineData("DelegatedPermissionGrant.ReadWrite.All", false)]
    public void Permissions_that_lead_to_global_admin_are_takeover(string permission, bool takeover)
    {
        Assert.True(EntraTenant.IsRisky(permission));
        Assert.Equal(takeover, EntraTenant.TakeoverPermissions.Contains(permission));
    }

    [Theory]
    [InlineData("ManagePermissionGrantsForSelf.microsoft-user-default-legacy", "Medium")]
    [InlineData("ManagePermissionGrantsForSelf.microsoft-user-default-low", null)]
    [InlineData("ManagePermissionGrantsForSelf.microsoft-user-default-recommended", null)]
    [InlineData("ManagePermissionGrantsForSelf.contoso-custom", "Low")]
    public void User_consent_is_flagged_for_the_legacy_and_custom_policies_only(string policy, string? severity)
    {
        var e = new EntraReport { TenantId = "t1", TenantSettings = new TenantSettings { UserConsentPolicies = [policy] } };
        var f = EntraTenant.Findings(e).SingleOrDefault(x => x.Code == "ENTRA-USER-CONSENT");
        Assert.Equal(severity, f?.Severity.ToString());
        if (f is not null) Assert.Equal("/tenants/t1", f.ResourceId);
    }

    [Fact]
    public void An_app_without_owners_says_why()
    {
        EntraReport Report(Action<EntraReport> set)
        {
            var e = new EntraReport { AppPermissions = [new AppPermissionGrant { PrincipalId = "sp1", PrincipalName = "app1", Permission = "Mail.ReadWrite" }] };
            set(e);
            return e;
        }
        string Detail(EntraReport e) => EntraTenant.Findings(e).Single(f => f.Code == "ENTRA-APP-PRIVILEGED").Detail;
        Assert.Contains("owners weren't read", Detail(Report(_ => { })));
        Assert.Contains("registered in another tenant", Detail(Report(e => { e.AppOwnersRead = ["sp1"]; e.ExternalApps = ["sp1"]; })));
        Assert.Contains("has no owners", Detail(Report(e => e.AppOwnersRead = ["sp1"])));
    }

    [Fact]
    public void The_standalone_script_is_parameterised_and_read_only()
    {
        var script = AccessCollectionScript.PowerShell();
        Assert.Contains("#Requires -Version 7.2", script);
        Assert.Contains("[string]$Subscription = ''", script);
        Assert.Contains("[switch]$SkipDirectory", script);
        Assert.Contains("[switch]$SkipEntra", script);
        // The same Graph reads as EntraDiscovery, as PowerShell literals.
        foreach (var read in EntraDiscovery.Reads) Assert.Contains("'" + read.Replace("'", "''") + "'", script);
        Assert.Contains("module = 'access'", script);
        Assert.Contains("doesn't need AzScope installed", script);
        Assert.DoesNotContain("__", script.Replace("__TOOL", ""));
        var methods = System.Text.RegularExpressions.Regex.Matches(script, @"'--method', '(\w+)'").Select(m => m.Groups[1].Value).Distinct();
        Assert.Equal(["get"], methods);
        foreach (var verb in new[] { "'post'", "'put'", "'patch'", "'delete'", "role assignment create", "az ad", "passwordCredentials", "keyCredentials" })
            Assert.DoesNotContain(verb, script, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false, true)]
    [InlineData(false, true, false, true)]
    [InlineData(false, false, true, false, true)]
    [InlineData(false, false, false, false, false, true)]
    [InlineData(false, false, true, false, false, true, 403)]
    public async Task The_script_run_against_a_fake_az_imports_the_same_as_a_live_read(bool single, bool skipDirectory, bool tenantOnly = false, bool managementGroup = false, bool pimRefused = false,
        bool groupsInEntra = false, int groupEligibleStatus = 200)
    {
        var pwsh = FindPwsh();
        if (pwsh is null) return;   // PowerShell 7 isn't installed here; CI installs it so this runs there

        var estate = new Estate();
        if (managementGroup)
            estate.Set("GET", AccessDiscovery.ManagementGroupDescendantsPath("mg-prod"), 200, $$$"""
                {"value":[{"type":"Microsoft.Management/managementGroups","name":"mg-child"},
                          {"type":"Microsoft.Management/managementGroups/subscriptions","name":"{{{SubA}}}","properties":{"displayName":"sub-a"}},
                          {"type":"Microsoft.Management/managementGroups/subscriptions","name":"{{{SubC}}}","properties":{"displayName":"sub-c"}}]}
                """);
        if (pimRefused)
        {
            // The az CLI token is refused PIM, and Graph Command Line Tools isn't consented: no eligible roles, and the note says so.
            foreach (var (k, v) in PimEstate(consented: false).Answers) estate.Set(k.Split(' ', 2)[0], k.Split(' ', 2)[1], v.Item1, v.Item2);
            estate.Set("GET", "/v1.0/me?$select=id", 200, $$$"""{"id":"{{{Alice}}}"}""");
        }
        if (groupsInEntra) estate.GroupsInEntra(groupEligibleStatus);
        if (groupEligibleStatus != 200)
        {
            // Refused to the Azure CLI, and Graph Command Line Tools isn't consented: the note says so either way.
            foreach (var (k, v) in PimEstate(consented: false).Answers.Where(a => !a.Key.Contains("roleManagement", StringComparison.OrdinalIgnoreCase)))
                estate.Set(k.Split(' ', 2)[0], k.Split(' ', 2)[1], v.Item1, v.Item2);
            estate.Set("GET", "/v1.0/me?$select=id", 200, $$$"""{"id":"{{{Alice}}}"}""");
        }
        var live = await Live(estate, single ? SubA : null, directory: !skipDirectory, entra: !skipDirectory, tenantOnly: tenantOnly, managementGroup: managementGroup ? "mg-prod" : null, oid: pimRefused ? Alice : null);
        if (pimRefused) Assert.True(live.Entra is { PimRead: false });
        var work = Directory.CreateTempSubdirectory("azscope-access-").FullName;
        try
        {
            var bin = Directory.CreateDirectory(Path.Combine(work, "bin")).FullName;
            File.WriteAllText(Path.Combine(work, "estate.json"), estate.FixtureJson());
            var fake = Path.Combine(bin, OperatingSystem.IsWindows() ? "az-fake.ps1" : "az");
            File.WriteAllText(fake, FakeAz.Replace("__FIXTURE__", Path.Combine(work, "estate.json")).Replace("__LOG__", Path.Combine(work, "az.log")));
            if (OperatingSystem.IsWindows())
                File.WriteAllText(Path.Combine(bin, "az.cmd"), $"@\"{pwsh}\" -NoProfile -NonInteractive -File \"%~dp0az-fake.ps1\" %*\r\n");
            else File.SetUnixFileMode(fake, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            File.WriteAllText(Path.Combine(work, AccessCollectionScript.FileName), AccessCollectionScript.PowerShell());
            List<string> args = ["-NoProfile", "-NonInteractive", "-File", Path.Combine(work, AccessCollectionScript.FileName), "-OutDir", Path.Combine(work, "out")];
            if (single) args.AddRange(["-Subscription", SubA.ToUpperInvariant()]);
            if (skipDirectory) args.Add("-SkipDirectory");
            if (tenantOnly) args.Add("-TenantOnly");
            if (managementGroup) args.AddRange(["-ManagementGroup", "mg-prod"]);

            var psi = new ProcessStartInfo(pwsh, args) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = work };
            psi.Environment["PATH"] = bin + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH");
            psi.Environment["DOTNET_ROLL_FORWARD"] = "Major";
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync().WaitAsync(TimeSpan.FromMinutes(4));
            Assert.True(p.ExitCode == 0, $"The script failed ({p.ExitCode}):\n{await stdout}\n{await stderr}");

            Assert.True(OfflineImport.IsIdentityCollection(Path.Combine(work, "out.zip")));
            await Assert.ThrowsAnyAsync<Exception>(() => OfflineImport.ImportAsync(Path.Combine(work, "out.zip")));
            var imported = await OfflineImport.ImportIdentityAsync(Path.Combine(work, "out.zip"));
            var access = imported.Access;
            string J(object? o) => JsonSerializer.Serialize(o, Snapshot.Json);
            Assert.Equal(J(live.Assignments), J(access.Assignments));
            Assert.Equal(J(live.Findings), J(access.Findings));
            Assert.Equal(J(live.Principals), J(access.Principals));
            Assert.Equal(J(live.GroupMembers), J(access.GroupMembers));
            Assert.Equal(J(live.DenyAssignments), J(access.DenyAssignments));
            Assert.Equal(!tenantOnly, access.DenyAssignments.Count == 1);
            Assert.Equal(J(live.GroupMembersRead), J(access.GroupMembersRead));
            Assert.Equal(J(live.GroupEligibleRead), J(access.GroupEligibleRead));
            Assert.Equal(live.GroupEligibleNote, access.GroupEligibleNote);
            if (groupsInEntra && groupEligibleStatus == 200) Assert.Contains(access.GroupMembers, m => m.Id == Hank && m.Eligible && m.Through == "grp-oncall");
            if (groupsInEntra) Assert.Contains(access.Entra!.Activity, a => a.PrincipalId == Gus);
            Assert.Equal(!skipDirectory, access.GroupMembers.Any(m => m.Id == Gus && m.Guest));
            Assert.Equal(J(live.Roles), J(access.Roles));
            Assert.Equal(J(live.Entra), J(access.Entra));
            Assert.Equal(!skipDirectory, access.Entra is { RolesRead: true, ConditionalAccessRead: true });
            Assert.Equal(!skipDirectory && !pimRefused, access.Entra is { PimRead: true });
            if (pimRefused) Assert.Contains("least-privilege review", access.Entra!.PimNote);
            Assert.Equal(!skipDirectory, access.DirectoryRead);
            Assert.DoesNotContain(access.Warnings, w => w.Contains("not in the collection"));

            // No secrets or certificate metadata in anything the script recorded.
            using (var zip = System.IO.Compression.ZipFile.OpenRead(Path.Combine(work, "out.zip")))
                foreach (var entry in zip.Entries.Where(x => x.FullName.StartsWith("calls/", StringComparison.Ordinal)))
                {
                    using var reader = new StreamReader(entry.Open());
                    var body = reader.ReadToEnd();
                    foreach (var word in new[] { "passwordCredentials", "keyCredentials", "\"hint\"", "secretText" })
                        Assert.DoesNotContain(word, body, StringComparison.OrdinalIgnoreCase);
                }
            Assert.Equal("identity", imported.Kind);   // identity only
            Assert.Equal(tenantOnly ? 0 : single ? 1 : 2, access.Subscriptions.Count);
            Assert.Equal(tenantOnly ? null : access.CollectedAt, access.RbacScannedAt);
            Assert.Equal(skipDirectory ? null : access.CollectedAt, access.EntraScannedAt);

            // Read-only: the fake az saw only these commands.
            var log = File.ReadAllLines(Path.Combine(work, "az.log"));
            Assert.All(log, l => Assert.Matches(@"^(account show|version|rest --method get --url https://(management\.azure\.com|graph\.microsoft\.com/v1\.0)/.+)( --only-show-errors -o json| -o json --only-show-errors)?$", l));
            Assert.Equal(!skipDirectory, log.Any(l => l.Contains("graph.microsoft.com")));
            if (single) Assert.DoesNotContain(log, l => l.Contains("subscriptions?") || l.Contains(SubC));
            if (tenantOnly) Assert.DoesNotContain(log, l => l.Contains("management.azure.com"));
            if (managementGroup) Assert.Contains(log, l => l.Contains("managementGroups/mg-prod/descendants"));
            if (managementGroup) Assert.DoesNotContain(log, l => l.Contains("/subscriptions?"));

        }
        finally { Directory.Delete(work, true); }
    }

    // ---------- PIM eligibility when the Azure CLI's token can't read it ----------

    private const string GraphToolsSp = "91000000-0000-4000-8000-000000000091";
    private const string GraphSp = "92000000-0000-4000-8000-000000000092";
    private const string PimRefused = """{"error":{"code":"UnauthorizedAccessException","message":"Attempted to perform an unauthorized operation."}}""";

    /// <summary>An estate whose PIM lists are refused to the main (az CLI) sign-in.</summary>
    private static Estate PimEstate(bool consented)
    {
        var estate = new Estate();
        estate.Set("GET", EntraDiscovery.EligiblePath, 403, PimRefused);
        estate.Set("GET", EntraDiscovery.ActivePath, 403, PimRefused);
        estate.Set("GET", PimAccess.ServicePrincipalPath(PimAccess.GraphToolsClientId), 200, consented ? $$$"""{"value":[{"id":"{{{GraphToolsSp}}}","appId":"{{{PimAccess.GraphToolsClientId}}}"}]}""" : """{"value":[]}""");
        estate.Set("GET", PimAccess.ServicePrincipalPath(PimAccess.GraphAppId), 200, $$$"""{"value":[{"id":"{{{GraphSp}}}","appId":"{{{PimAccess.GraphAppId}}}"}]}""");
        estate.Set("GET", PimAccess.GrantsPath(GraphToolsSp), 200,
            $$$"""{"value":[{"clientId":"{{{GraphToolsSp}}}","consentType":"AllPrincipals","resourceId":"{{{GraphSp}}}","scope":"User.Read RoleEligibilitySchedule.Read.Directory RoleAssignmentSchedule.Read.Directory"},{"clientId":"{{{GraphToolsSp}}}","consentType":"Principal","principalId":"{{{Bob}}}","resourceId":"{{{GraphSp}}}","scope":"RoleManagement.ReadWrite.Directory"}]}""");
        return estate;
    }

    private static async Task<(AccessReport Report, List<IReadOnlyList<string>> Asked)> LivePim(Estate main, Estate? tools, bool readAudit = false)
    {
        var asked = new List<IReadOnlyList<string>>();
        var handler = new Handler(main);
        using var arm = new ArmClient(new User(), null, inner: handler);
        using var graph = new GraphClient(new User(oid: Alice), Tenant, inner: handler);
        GraphClient Tools(IReadOnlyList<string> scopes) { asked.Add(scopes); return new GraphClient(new User(oid: Alice), Tenant, inner: new Handler(tools ?? main), scopes: scopes); }
        var entra = new EntraDiscovery(graph) { ReadAudit = readAudit, PimClient = Tools };
        var d = new AccessDiscovery(arm, new GraphDirectory(graph) { PimClient = Tools }, entra: entra) { EntraTenantId = Tenant };
        return (await d.ReadAsync([]), asked);
    }

    [Fact]
    public async Task Eligible_entra_roles_are_read_through_graph_command_line_tools_when_the_tenant_already_consented()
    {
        // The second sign-in gets the whole PIM list (its token carries the permission the az CLI one lacks).
        var (report, asked) = await LivePim(PimEstate(consented: true), new Estate(), readAudit: true);
        var e = report.Entra!;
        Assert.True(e.PimRead);
        Assert.Equal(PimAccess.GraphToolsName, e.PimVia);
        // Only the read permissions already granted are asked for, by name: never a write one, never a consent.
        Assert.Equal(["RoleEligibilitySchedule.Read.Directory", "RoleAssignmentSchedule.Read.Directory"], Assert.Single(asked));
        Assert.Single(e.Assignments, a => a.State == AssignmentState.Eligible && a.PrincipalId == Erin && a.RoleDefinitionId == EntraRoles.GlobalAdministrator);
        Assert.True(e.Assignments.Single(a => a.PrincipalId == Dave).PimActivated);   // activations read the same way
        Assert.Contains(PimAccess.GraphToolsName, e.PimNote);
        // Erin is only eligible for Global Administrator: she's still a role holder whose audit log is read.
        Assert.Contains(Erin, EntraDiscovery.AuditPrincipals(e));
        Assert.Contains(e.Activity, x => x.PrincipalId == Erin);
    }

    [Fact]
    public async Task Without_consent_no_second_sign_in_is_made_and_the_note_says_what_is_missing()
    {
        var (report, asked) = await LivePim(PimEstate(consented: false), null);
        var e = report.Entra!;
        Assert.Empty(asked);   // nothing to sign in to without a prompt
        Assert.False(e.PimRead);
        Assert.DoesNotContain(e.Assignments, a => a.State == AssignmentState.Eligible);
        Assert.Contains("only eligible aren't in the least-privilege review", e.PimNote);
        Assert.Contains("never gives that consent", e.PimNote);
    }

    [Fact]
    public void Only_read_permissions_already_granted_are_requested()
    {
        HashSet<string> Set(params string[] s) => new(s, StringComparer.OrdinalIgnoreCase);
        Assert.Empty(PimAccess.ScopesToRequest(Set("User.Read", "RoleManagement.ReadWrite.Directory", "RoleEligibilitySchedule.ReadWrite.Directory")));
        Assert.Equal(["RoleManagement.Read.Directory"], PimAccess.ScopesToRequest(Set("RoleManagement.Read.Directory")));
        Assert.Equal(["RoleEligibilitySchedule.Read.Directory", "RoleManagement.Read.All"], PimAccess.ScopesToRequest(Set("RoleEligibilitySchedule.Read.Directory", "RoleManagement.Read.All")));
    }

    [Fact]
    public async Task A_licence_refusal_never_tries_a_second_sign_in()
    {
        var estate = PimEstate(consented: true);
        estate.Set("GET", EntraDiscovery.EligiblePath, 400, """{"error":{"code":"AadPremiumLicenseRequired","message":"The tenant needs an AAD Premium 2 license."}}""");
        var (report, asked) = await LivePim(estate, null);
        Assert.Empty(asked);
        Assert.Contains("Entra ID P2", report.Entra!.PimNote);
    }

    [Fact]
    public async Task Someone_only_eligible_is_in_the_least_privilege_review_with_their_roles_marked_eligible()
    {
        var report = await Live(new Estate());
        var rows = EntraLeastPrivilege.Review(report, includeUnread: true);
        var erin = Assert.Single(rows, x => x.PrincipalId == Erin);
        Assert.Equal("Global Administrator (eligible)", erin.HeldRoles);
        Assert.Contains(EntraRoles.GlobalAdministrator, erin.HeldRoleIds);   // compared like an active role
        Assert.False(erin.Standing);
        Assert.Equal("Global Administrator", rows.Single(x => x.PrincipalId == Alice).HeldRoles);   // active: no label
    }

    [Theory]
    [InlineData("GET", "/v1.0/oauth2PermissionGrants", true)]
    [InlineData("POST", "/v1.0/oauth2PermissionGrants", false)]
    [InlineData("POST", "/v1.0/roleManagement/directory/roleAssignmentScheduleRequests", false)]
    [InlineData("POST", "/v1.0/roleManagement/directory/roleEligibilityScheduleRequests", false)]
    public void Pim_reads_pass_the_graph_guard_and_activation_never_does(string method, string path, bool allowed) =>
        Assert.Equal(allowed, GraphReadOnlyGuard.IsAllowed(new HttpMethod(method), new Uri(GraphClient.Endpoint, path)));

    // ---------- helpers ----------

    private static async Task<AccessReport> Live(Estate estate, string? single = null, bool directory = true, bool entra = true, bool readAudit = true, bool tenantOnly = false, string? managementGroup = null, string? oid = null, bool readDenies = true)
    {
        var handler = new Handler(estate);
        using var arm = new ArmClient(new User(), single, inner: handler);
        using var graph = new GraphClient(new User(oid: oid), Tenant, inner: handler);
        var d = new AccessDiscovery(arm, directory ? new GraphDirectory(graph) : new RecordedDirectory([], false, "skipped"), entra: entra ? new EntraDiscovery(graph) { ReadAudit = readAudit } : null) { EntraTenantId = Tenant, ReadDenyAssignments = readDenies };
        var targets = tenantOnly ? []
            : managementGroup is not null ? await d.ResolveManagementGroupAsync(managementGroup, Tenant, default)
            : await d.ResolveTargetsAsync(single, null, Tenant, default);
        return await d.ReadAsync(targets);
    }

    private static string? FindPwsh()
    {
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
            foreach (var name in new[] { "pwsh", "pwsh.exe" })
                if (dir.Length > 0 && File.Exists(Path.Combine(dir, name))) return Path.Combine(dir, name);
        return null;
    }

    private sealed class User(bool app = false, string? oid = null) : TokenCredential
    {
        private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        private string Oid => oid is null ? "" : $",\"oid\":\"{oid}\"";
        private string Jwt => $"{B64("{\"alg\":\"none\"}")}.{B64(app ? "{\"idtyp\":\"app\",\"roles\":[\"x\"]}" : $"{{\"upn\":\"user@contoso.example\",\"tid\":\"{Tenant}\",\"scp\":\"User.Read.All Directory.AccessAsUser.All user_impersonation\"{Oid}}}")}.sig";
        /// <summary>The scopes each token was asked for.</summary>
        public List<string[]> Asked { get; } = [];
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) { lock (Asked) Asked.Add(r.Scopes); return new(Jwt, DateTimeOffset.UtcNow.AddHours(1)); }
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }

    private sealed class Handler(Estate estate) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var (status, body) = estate.Answer(request.Method.Method, request.RequestUri!.PathAndQuery);
            return Task.FromResult(new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    private sealed class Estate
    {
        private readonly Dictionary<string, (int, string)> _answers = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Status for every principal lookup (users, groups, servicePrincipals filtered by id).</summary>
        public int GraphStatus { get; set; } = 200;
        private const string Refused = """{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}""";
        private static readonly System.Text.RegularExpressions.Regex Lookup = new(@"^/v1\.0/(users|groups|servicePrincipals)\?\$filter=id in \((.*)\)&\$select=", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

        public void Set(string method, string pathAndQuery, int status, string body) => _answers[$"{method} {Uri.UnescapeDataString(pathAndQuery)}"] = (status, body);
        /// <summary>Every answer set by hand, keyed "METHOD path".</summary>
        public IReadOnlyDictionary<string, (int, string)> Answers => _answers;

        /// <summary>When the audit entries happened, in days before now (over 8, so the log looks like P1's 30 days).</summary>
        private readonly int AuditAgeDays;

        public (int, string) Answer(string method, string pathAndQuery)
        {
            var path = Uri.UnescapeDataString(pathAndQuery);
            if (_answers.TryGetValue($"{method} {path}", out var a)) return a;
            if (Lookup.Match(path) is { Success: true } m)
            {
                if (GraphStatus != 200) return (GraphStatus, Refused);
                var hits = Directory.Where(d => d.Coll.Equals(m.Groups[1].Value, StringComparison.OrdinalIgnoreCase) && m.Groups[2].Value.Contains(d.Id, StringComparison.OrdinalIgnoreCase)).Select(d => d.Json);
                return (200, $"{{\"value\":[{string.Join(",", hits)}]}}");
            }
            return (404, $$$"""{"error":{"code":"NotFound","message":"{{{method}}} {{{pathAndQuery.Replace("\"", "'")}}} isn't in the test estate."}}""");
        }

        private static string RoleDefId(string sub, string guid) => $"/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{guid}";
        private static string Builtin(string guid, string name) =>
            $$$"""{"id":"/providers/Microsoft.Authorization/roleDefinitions/{{{guid}}}","name":"{{{guid}}}","properties":{"roleName":"{{{name}}}","type":"BuiltInRole","permissions":[{"actions":["*"],"notActions":[]}],"assignableScopes":["/"]}}""";
        private static string Assignment(string id, string scope, string role, string principal, string type) =>
            $$$"""{"id":"{{{scope.TrimEnd('/')}}}/providers/Microsoft.Authorization/roleAssignments/{{{id}}}","name":"{{{id}}}","properties":{"scope":"{{{scope}}}","roleDefinitionId":"/subscriptions/{{{SubA}}}/providers/Microsoft.Authorization/roleDefinitions/{{{role}}}","principalId":"{{{principal}}}","principalType":"{{{type}}}","createdOn":"2026-01-01T00:00:00Z"}}""";

        private static readonly (string Id, string Coll, string Json)[] Directory =
        [
            (Alice, "users", $$$"""{"id":"{{{Alice}}}","displayName":"alice","userPrincipalName":"alice@contoso.example","userType":"Member","accountEnabled":true}"""),
            (Bob, "users", $$$"""{"id":"{{{Bob}}}","displayName":"Bob","userPrincipalName":"bob_fabrikam.example#EXT#@contoso.example","userType":"Guest","accountEnabled":true}"""),
            (Carol, "users", $$$"""{"id":"{{{Carol}}}","displayName":"Carol","userPrincipalName":"carol@contoso.example","userType":"Member","accountEnabled":false}"""),
            (Dave, "users", $$$"""{"id":"{{{Dave}}}","displayName":"Dave","userPrincipalName":"dave@contoso.example","userType":"Member","accountEnabled":true}"""),
            (Erin, "users", $$$"""{"id":"{{{Erin}}}","displayName":"Erin","userPrincipalName":"erin@contoso.example","userType":"Member","accountEnabled":true}"""),
            (GrpPlatform, "groups", $$$"""{"id":"{{{GrpPlatform}}}","displayName":"grp-platform"}"""),
            (Fiona, "users", $$$"""{"id":"{{{Fiona}}}","displayName":"Fiona","userPrincipalName":"fiona@contoso.example","userType":"Member","accountEnabled":true}"""),
            (GrpOnCall, "groups", $$$"""{"id":"{{{GrpOnCall}}}","displayName":"grp-oncall"}"""),
            (GrpOps, "groups", $$$"""{"id":"{{{GrpOps}}}","displayName":"grp-ops"}"""),
            (BreakGlass, "users", $$$"""{"id":"{{{BreakGlass}}}","displayName":"Break Glass","userPrincipalName":"breakglass@contoso.example","userType":"Member","accountEnabled":true}"""),
            (SpPipeline, "servicePrincipals", $$$"""{"id":"{{{SpPipeline}}}","displayName":"sp-pipeline","appId":"0000aaaa-0000-4000-8000-000000000000","servicePrincipalType":"Application","accountEnabled":true}"""),
        ];

        public Estate(int auditAgeDays = 20)
        {
            AuditAgeDays = auditAgeDays;
            const string R = AccessDiscovery.ApiResources;
            const string MG = "/providers/Microsoft.Management/managementGroups/mg-platform";
            Set("GET", $"/subscriptions/{SubA}?api-version={R}", 200, $$$"""{"subscriptionId":"{{{SubA}}}","displayName":"sub-a","tenantId":"{{{Tenant}}}"}""");
            // Deny assignments: a managed application locks its resource group (everyone but the publisher's pipeline); none in C.
            Set("GET", AccessDiscovery.DenyAssignmentsPath(SubA), 200, $$$"""{"value":[{"id":"/subscriptions/{{{SubA}}}/resourceGroups/rg-app/providers/Microsoft.Authorization/denyAssignments/da1","name":"da1","properties":{"denyAssignmentName":"Denied by managed app","description":"Created by Managed Application","scope":"/subscriptions/{{{SubA}}}/resourceGroups/rg-app","permissions":[{"actions":["*/write","*/delete"],"notActions":["Microsoft.Network/networkSecurityGroups/join/action"],"dataActions":[],"notDataActions":[]}],"principals":[{"id":"00000000-0000-0000-0000-000000000000","type":"SystemDefined"}],"excludePrincipals":[{"id":"{{{SpPipeline}}}","type":"ServicePrincipal"}],"doNotApplyToChildScopes":false,"isSystemProtected":true}}]}""");
            Set("GET", AccessDiscovery.DenyAssignmentsPath(SubC), 200, """{"value":[]}""");
            // Group members (transitive): grp-platform over two pages (a nested group and a device are skipped), grp-ops with a guest.
            Set("GET", GraphDirectory.MembersPath(GrpPlatform), 200, $$$"""{"value":[{"@odata.type":"#microsoft.graph.user","id":"{{{Dave}}}","displayName":"Dave","userPrincipalName":"dave@contoso.example","userType":"Member","accountEnabled":true},{"@odata.type":"#microsoft.graph.group","id":"{{{GrpOps}}}","displayName":"grp-ops"},{"@odata.type":"#microsoft.graph.device","id":"0d000000-0000-4000-8000-00000000000d","displayName":"laptop"}],"@odata.nextLink":"https://graph.microsoft.com{{{GraphDirectory.MembersPath(GrpPlatform)}}}&$skiptoken=m2"}""");
            Set("GET", GraphDirectory.MembersPath(GrpPlatform) + "&$skiptoken=m2", 200, $$$"""{"value":[{"@odata.type":"#microsoft.graph.servicePrincipal","id":"{{{SpReader}}}","displayName":"sp-reader","servicePrincipalType":"Application","accountEnabled":true}]}""");
            Set("GET", GraphDirectory.MembersPath(GrpOps), 200, $$$"""{"value":[{"@odata.type":"#microsoft.graph.user","id":"{{{Gus}}}","displayName":"Gus","userPrincipalName":"gus_fabrikam.example#EXT#@contoso.example","userType":"Guest","accountEnabled":true}]}""");
            Set("GET", $"/subscriptions?api-version={R}", 200,
                $$$"""{"value":[{"subscriptionId":"{{{SubC.ToUpperInvariant()}}}","displayName":"sub-c","tenantId":"{{{Tenant}}}"}],"nextLink":"https://management.azure.com/subscriptions?api-version={{{R}}}&%24skiptoken=pg%3D2"}""");
            Set("GET", $"/subscriptions?api-version={R}&$skiptoken=pg=2", 200, $$$"""{"value":[{"subscriptionId":"{{{SubA}}}","displayName":"sub-a","tenantId":"{{{Tenant}}}"}]}""");

            // Role definitions: the full list in A (the first by id); Deployer only by id in C.
            var custom = $$$"""{"id":"{{{RoleDefId(SubA, PlatformOps)}}}","name":"{{{PlatformOps}}}","properties":{"roleName":"Platform Ops","type":"CustomRole","permissions":[{"actions":["*"],"notActions":[]}],"assignableScopes":["/subscriptions/{{{SubA}}}"]}}""";
            Set("GET", AccessDiscovery.DefinitionsPath(SubA), 200,
                $$$"""{"value":[{{{Builtin(AccessIds.Owner, "Owner")}}},{{{Builtin(AccessIds.Contributor, "Contributor")}}},{{{Builtin(AccessIds.UserAccessAdministrator, "User Access Administrator")}}}],"nextLink":"https://management.azure.com/subscriptions/{{{SubA}}}/providers/Microsoft.Authorization/roleDefinitions?api-version={{{AccessDiscovery.ApiAuthorization}}}&$skiptoken=r2"}""");
            Set("GET", AccessDiscovery.DefinitionsPath(SubA) + "&$skiptoken=r2", 200,
                $$$"""{"value":[{{{Builtin("acdd72a7-3385-48ef-bd42-f606fba81ae7", "Reader")}}},{{{custom}}}]}""");
            Set("GET", AccessDiscovery.DefinitionPath(SubC, Deployer), 200,
                $$$"""{"id":"{{{RoleDefId(SubC, Deployer)}}}","name":"{{{Deployer}}}","properties":{"roleName":"Deployer","type":"CustomRole","permissions":[{"actions":["Microsoft.Web/*"],"notActions":[]}],"assignableScopes":["/subscriptions/{{{SubC}}}"]}}""");

            var root = Assignment("ra-root", "/", AccessIds.Owner, Alice, "User");
            var mg = Assignment("ra-mg", MG, AccessIds.Contributor, GrpPlatform, "Group");
            Set("GET", AccessDiscovery.AssignmentsPath(SubA), 200, $"{{\"value\":[{root},{mg}," +
                Assignment("ra-bob", $"/subscriptions/{SubA}", AccessIds.Owner, Bob, "User") + "," +
                Assignment("ra-sp", $"/subscriptions/{SubA}", AccessIds.UserAccessAdministrator, SpPipeline, "ServicePrincipal") + "," +
                Assignment("ra-gone", $"/subscriptions/{SubA}/resourceGroups/rg-app", "acdd72a7-3385-48ef-bd42-f606fba81ae7", Gone, "User") + "," +
                Assignment("ra-carol", $"/subscriptions/{SubA}", AccessIds.Owner, Carol, "User") + "," +
                Assignment("ra-dave", $"/subscriptions/{SubA}", AccessIds.Owner, Dave, "User") + "," +
                Assignment("ra-ops", $"/subscriptions/{SubA}/resourceGroups/rg-ops", PlatformOps, GrpOps, "Group") + "]}");
            Set("GET", AccessDiscovery.AssignmentsPath(SubC), 200, $"{{\"value\":[{root},{mg}," +
                Assignment("ra-deploy", $"/subscriptions/{SubC}/resourceGroups/rg-web", Deployer, SpPipeline, "ServicePrincipal") + "]}");

            // Resource groups and resources (two pages in A), for the per-resource view.
            string Res(string sub, string rg, string type, string name) =>
                $$$"""{"id":"/subscriptions/{{{sub}}}/resourceGroups/{{{rg}}}/providers/{{{type}}}/{{{name}}}","name":"{{{name}}}","type":"{{{type}}}","location":"uksouth","tags":{"owner":"someone"}}""";
            string Rg(string sub, string rg) => $$$"""{"id":"/subscriptions/{{{sub}}}/resourceGroups/{{{rg}}}","name":"{{{rg}}}","type":"Microsoft.Resources/resourceGroups","location":"uksouth"}""";
            Set("GET", AccessDiscovery.ResourceGroupsPath(SubA), 200, "{\"value\":[" + Rg(SubA, "rg-app") + "," + Rg(SubA, "rg-ops") + "," + Rg(SubA, "rg-empty") + "]}");
            Set("GET", AccessDiscovery.ResourcesPath(SubA), 200, "{\"value\":[" + Res(SubA, "rg-app", "Microsoft.Storage/storageAccounts", "stapp") +
                $"],\"nextLink\":\"https://management.azure.com/subscriptions/{SubA}/resources?api-version={AccessDiscovery.ApiResourceList}&%24skiptoken=r2\"}}");
            Set("GET", AccessDiscovery.ResourcesPath(SubA) + "&$skiptoken=r2", 200, "{\"value\":[" + Res(SubA, "rg-ops", "Microsoft.KeyVault/vaults", "kv-ops") + "]}");
            Set("GET", AccessDiscovery.ResourceGroupsPath(SubC), 200, "{\"value\":[" + Rg(SubC, "rg-web") + "]}");
            Set("GET", AccessDiscovery.ResourcesPath(SubC), 200, "{\"value\":[" + Res(SubC, "rg-web", "Microsoft.Web/sites", "web-shop") + "]}");

            Set("GET", AccessDiscovery.EligiblePath(SubA), 200,
                $$$$"""{"value":[{"id":"/subscriptions/{{{{SubA}}}}/providers/Microsoft.Authorization/roleEligibilityScheduleInstances/el-erin","properties":{"scope":"/subscriptions/{{{{SubA}}}}","roleDefinitionId":"{{{{RoleDefId(SubA, AccessIds.Owner)}}}}","principalId":"{{{{Erin}}}}","principalType":"User","endDateTime":"2027-06-30T00:00:00Z","expandedProperties":{"principal":{"displayName":"Erin","email":"erin@contoso.example","type":"User"},"roleDefinition":{"displayName":"Owner"} } } }]}""");
            Set("GET", AccessDiscovery.ActivatedPath(SubA), 200,
                $$$"""{"value":[{"id":"x1","properties":{"scope":"/subscriptions/{{{SubA}}}","roleDefinitionId":"{{{RoleDefId(SubA, AccessIds.Owner)}}}","principalId":"{{{Dave}}}","principalType":"User","assignmentType":"Activated","endDateTime":"2026-11-25T20:00:00Z","originRoleAssignmentId":"/subscriptions/{{{SubA}}}/providers/Microsoft.Authorization/roleAssignments/ra-dave"}},{"id":"x2","properties":{"scope":"/subscriptions/{{{SubA}}}","roleDefinitionId":"{{{RoleDefId(SubA, AccessIds.Owner)}}}","principalId":"{{{Bob}}}","principalType":"User","assignmentType":"Assigned"}}]}""");
            var noPim = """{"error":{"code":"AadPremiumLicenseRequired","message":"Microsoft Entra ID P2 or Governance is required."}}""";
            Set("GET", AccessDiscovery.EligiblePath(SubC), 400, noPim);
            Set("GET", AccessDiscovery.ActivatedPath(SubC), 400, noPim);
            Entra();
        }

        private static string EntraRole(string id, string name, bool privileged) =>
            $$$"""{"id":"{{{id}}}","templateId":"{{{id}}}","displayName":"{{{name}}}","isBuiltIn":true,"isPrivileged":{{{(privileged ? "true" : "false")}}},"rolePermissions":[{"allowedResourceActions":["microsoft.directory/groups/members/update"]}]}""";

        private static string EntraAssignment(string id, string role, string principal, string odata) =>
            $$$"""{"id":"{{{id}}}","roleDefinitionId":"{{{role}}}","principalId":"{{{principal}}}","directoryScopeId":"/"}""";

        /// <summary>Entra roles, PIM and Conditional Access for the tenant.</summary>
        private void Entra()
        {
            Set("GET", EntraDiscovery.RolesPath, 200, "{\"value\":[" + string.Join(",",
                EntraRole(EntraRoles.GlobalAdministrator, "Global Administrator", true), EntraRole(EntraRoles.PrivilegedRoleAdministrator, "Privileged Role Administrator", true),
                EntraRole(EntraRoles.UserAdministrator, "User Administrator", true), EntraRole(EntraRoles.GroupsAdministrator, "Groups Administrator", false),
                EntraRole(EntraRoles.GlobalReader, "Global Reader", false)) + "]}");
            Set("GET", EntraDiscovery.AssignmentsPath, 200, "{\"value\":[" + string.Join(",",
                EntraAssignment("ea-alice", EntraRoles.GlobalAdministrator, Alice, "user"), EntraAssignment("ea-bg", EntraRoles.GlobalAdministrator, BreakGlass, "user"),
                EntraAssignment("ea-dave", EntraRoles.GlobalAdministrator, Dave, "user"), EntraAssignment("ea-bob", EntraRoles.UserAdministrator, Bob, "user"),
                EntraAssignment("ea-sp", EntraRoles.PrivilegedRoleAdministrator, SpPipeline, "servicePrincipal"), EntraAssignment("ea-carol", EntraRoles.GroupsAdministrator, Carol, "user")) +
                "],\"@odata.nextLink\":\"https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?$skiptoken=p2\"}");
            Set("GET", EntraDiscovery.AssignmentsPath + "?$skiptoken=p2", 200, "{\"value\":[" + EntraAssignment("ea-gone", EntraRoles.GlobalReader, Gone, "user") + "]}");
            Set("GET", EntraDiscovery.EligiblePath, 200,
                $$$"""{"value":[{"id":"el-erin","roleDefinitionId":"{{{EntraRoles.GlobalAdministrator}}}","principalId":"{{{Erin}}}","directoryScopeId":"/","memberType":"Direct","startDateTime":"2026-01-01T00:00:00Z","endDateTime":"2027-01-01T00:00:00Z"}]}""");
            Set("GET", EntraDiscovery.ActivePath, 200,
                $$$"""{"value":[{"id":"ai-dave","roleDefinitionId":"{{{EntraRoles.GlobalAdministrator}}}","principalId":"{{{Dave}}}","directoryScopeId":"/","assignmentType":"Activated","memberType":"Direct","startDateTime":"2026-11-25T10:00:00Z","endDateTime":"2026-11-25T18:00:00Z"},{"id":"ai-alice","roleDefinitionId":"{{{EntraRoles.GlobalAdministrator}}}","principalId":"{{{Alice}}}","directoryScopeId":"/","assignmentType":"Assigned","memberType":"Direct"}]}""");
            Set("GET", EntraDiscovery.SettingsPath, 200,
                $$$"""{"value":[{"id":"pa-ga","roleDefinitionId":"{{{EntraRoles.GlobalAdministrator}}}","policy":{"id":"p-ga","rules":[{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyExpirationRule","id":"Expiration_EndUser_Assignment","isExpirationRequired":true,"maximumDuration":"PT10H"},{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyEnablementRule","id":"Enablement_EndUser_Assignment","enabledRules":["Justification"]},{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyApprovalRule","id":"Approval_EndUser_Assignment","setting":{"isApprovalRequired":false}},{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyExpirationRule","id":"Expiration_Admin_Assignment","isExpirationRequired":false}]}},{"id":"pa-ua","roleDefinitionId":"{{{EntraRoles.UserAdministrator}}}","policy":{"id":"p-ua","rules":[{"id":"Enablement_EndUser_Assignment","enabledRules":["MultiFactorAuthentication","Justification"]},{"id":"Expiration_EndUser_Assignment","maximumDuration":"PT8H"}]}}]}""");
            Set("GET", EntraDiscovery.PoliciesPath, 200,
                $$$"""{"value":[{"id":"ca-admins","displayName":"Require MFA for admins","state":"enabled","conditions":{"users":{"includeUsers":[],"excludeUsers":["{{{BreakGlass}}}"],"includeGroups":[],"excludeGroups":[],"includeRoles":["{{{EntraRoles.GlobalAdministrator}}}"],"excludeRoles":[]},"applications":{"includeApplications":["All"],"excludeApplications":[]},"clientAppTypes":["all"]},"grantControls":{"operator":"OR","builtInControls":["mfa"]}},{"id":"ca-all","displayName":"MFA for everyone off-site","state":"enabled","conditions":{"users":{"includeUsers":["All"],"excludeUsers":[],"includeGroups":[],"excludeGroups":["{{{GrpOps}}}"],"includeRoles":[],"excludeRoles":[]},"applications":{"includeApplications":["All"]},"locations":{"includeLocations":["All"],"excludeLocations":["AllTrusted"]},"clientAppTypes":["all"]},"grantControls":{"operator":"OR","builtInControls":["mfa"]}},{"id":"ca-legacy","displayName":"Block legacy authentication","state":"enabledForReportingButNotEnforced","conditions":{"users":{"includeUsers":["All"]},"applications":{"includeApplications":["All"]},"clientAppTypes":["exchangeActiveSync","other"]},"grantControls":{"operator":"OR","builtInControls":["block"]}},{"id":"ca-old","displayName":"Old pilot","state":"disabled","conditions":{"users":{"includeUsers":["{{{Carol}}}"]},"applications":{"includeApplications":["All"]}},"grantControls":{"operator":"OR","builtInControls":["compliantDevice"]}}]}""");
            Set("GET", EntraDiscovery.SecurityDefaultsPath, 200, """{"id":"00000000-0000-0000-0000-000000000005","isEnabled":false}""");

            // Tenant settings, and apps holding Microsoft Graph application permissions (G8, G9).
            Set("GET", EntraTenant.AuthorizationPolicyPath, 200, """{"id":"authorizationPolicy","allowInvitesFrom":"everyone","guestUserRoleId":"10dae51f-b6af-4016-8d66-8c2a99b929b3","defaultUserRolePermissions":{"allowedToCreateApps":true,"permissionGrantPoliciesAssigned":["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]}}""");
            Set("GET", EntraTenant.GraphServicePrincipalPath, 200, $$$"""{"value":[{"id":"{{{GraphSpObject}}}","appId":"{{{EntraTenant.GraphAppId}}}","appRoles":[{"id":"9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8","value":"RoleManagement.ReadWrite.Directory"},{"id":"810c84a8-4a9e-49e6-bf7d-12d183f40d01","value":"Mail.Read"}]}]}""");
            Set("GET", EntraTenant.Fill(EntraTenant.AssignedToTemplate, GraphSpObject), 200, $$$"""{"value":[{"principalId":"{{{SpPipeline}}}","principalType":"ServicePrincipal","principalDisplayName":"sp-pipeline","appRoleId":"9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"},{"principalId":"{{{SpReader}}}","principalType":"ServicePrincipal","principalDisplayName":"sp-mailreader","appRoleId":"810c84a8-4a9e-49e6-bf7d-12d183f40d01"}]}""");
            Set("GET", EntraTenant.Fill(EntraTenant.OwnersTemplate, SpPipeline), 200, $$$"""{"value":[{"id":"{{{Carol}}}","displayName":"Carol","userPrincipalName":"carol@contoso.example"}]}""");
            Set("GET", EntraTenant.Fill(EntraTenant.ServicePrincipalTemplate, SpPipeline), 200, $$$"""{"id":"{{{SpPipeline}}}","appId":"{{{PipelineAppId}}}","displayName":"sp-pipeline"}""");
            Set("GET", EntraTenant.Fill(EntraTenant.ApplicationTemplate, PipelineAppId), 200, """{"value":[{"id":"a1a00000-0000-4000-8000-0000000000a1"}]}""");
            Set("GET", EntraTenant.Fill(EntraTenant.ApplicationOwnersTemplate, "a1a00000-0000-4000-8000-0000000000a1"), 200, $$$"""{"value":[{"id":"{{{Bob}}}","displayName":"Bob","userPrincipalName":"bob@fabrikam.example"}]}""");

            // Authentication methods: what the tenant allows, and who has registered what (two pages).
            Set("GET", EntraDiscovery.AuthMethodsPolicyPath, 200, """
                {"id":"authenticationMethodsPolicy","policyMigrationState":"migrationInProgress","authenticationMethodConfigurations":[
                  {"@odata.type":"#microsoft.graph.fido2AuthenticationMethodConfiguration","id":"Fido2","state":"enabled","includeTargets":[{"targetType":"group","id":"all_users"}]},
                  {"@odata.type":"#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration","id":"MicrosoftAuthenticator","state":"enabled","includeTargets":[{"targetType":"group","id":"all_users"}]},
                  {"@odata.type":"#microsoft.graph.smsAuthenticationMethodConfiguration","id":"Sms","state":"enabled","includeTargets":[{"targetType":"group","id":"all_users"}],"excludeTargets":[]},
                  {"@odata.type":"#microsoft.graph.voiceAuthenticationMethodConfiguration","id":"Voice","state":"disabled","includeTargets":[]}]}
                """);
            string Reg(string id, string upn, string type, bool capable, params string[] methods) =>
                $$$"""{"id":"{{{id}}}","userPrincipalName":"{{{upn}}}","userDisplayName":"{{{upn.Split('@')[0]}}}","userType":"{{{type}}}","isAdmin":false,"isMfaRegistered":{{{(capable ? "true" : "false")}}},"isMfaCapable":{{{(capable ? "true" : "false")}}},"isPasswordlessCapable":false,"isSsprRegistered":false,"methodsRegistered":[{{{string.Join(",", methods.Select(m => $"\"{m}\""))}}}]}""";
            Set("GET", EntraDiscovery.RegistrationPath, 200, "{\"value\":[" + string.Join(",",
                Reg(Alice, "alice@contoso.example", "member", true, "microsoftAuthenticatorPush"),
                Reg(Dave, "dave@contoso.example", "member", true, "mobilePhone"),
                Reg(Erin, "erin@contoso.example", "member", false)) +
                "],\"@odata.nextLink\":\"https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$skiptoken=r2\"}");
            Set("GET", EntraDiscovery.RegistrationPath + "?$skiptoken=r2", 200, "{\"value\":[" + string.Join(",",
                Reg(BreakGlass, "breakglass@contoso.example", "member", true, "fido2SecurityKey"),
                Reg(Bob, "bob_fabrikam.example#EXT#@contoso.example", "guest", true, "softwareOneTimePasscode"),
                Reg("f7000000-0000-4000-8000-000000000007", "frank@contoso.example", "member", false),
                Reg("f8000000-0000-4000-8000-000000000008", "george@contoso.example", "member", true, "microsoftAuthenticatorPush")) + "]}");

            // The directory audit log for each role holder (least privilege). Most have none.
            var since = EntraDiscovery.DefaultAuditSince(DateTimeOffset.UtcNow, 30);
            foreach (var id in new[] { Alice, BreakGlass, Dave, Bob, SpPipeline, Carol, Gone, Erin })
                Set("GET", EntraDiscovery.AuditPath(id, since), 200, """{"value":[]}""");
            var when = DateTimeOffset.UtcNow.AddDays(-AuditAgeDays).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
            string Audit(string id, string category, string activity, string result = "success", string service = "Core Directory") =>
                $$$"""{"id":"{{{id}}}","category":"{{{category}}}","activityDisplayName":"{{{activity}}}","activityDateTime":"{{{when}}}","result":"{{{result}}}","loggedByService":"{{{service}}}","targetResources":[{"id":"t1","modifiedProperties":[{"displayName":"KeyDescription","hint":"abc"}]}]}""";
            var alice = EntraDiscovery.AuditPath(Alice, since);
            Set("GET", alice, 200, "{\"value\":[" + string.Join(",", Audit("a1", "GroupManagement", "Add member to group"), Audit("a2", "GroupManagement", "Add member to group"),
                Audit("a3", "GroupManagement", "Remove member from group"), Audit("a4", "UserManagement", "Update user", result: "failure"),
                Audit("a5", "RoleManagement", "Add member to role completed (PIM activation)", service: "PIM")) +
                $"],\"@odata.nextLink\":\"https://graph.microsoft.com{alice}&$skiptoken=a2\"}}");
            Set("GET", alice + "&$skiptoken=a2", 200, "{\"value\":[" + Audit("a6", "GroupManagement", "Add member to group") + "]}");
            Set("GET", EntraDiscovery.AuditPath(Dave, since), 200, "{\"value\":[" + Audit("d1", "UserManagement", "Update user") + "," + Audit("d2", "UserManagement", "Update user") + "]}");
            Set("GET", EntraDiscovery.AuditPath(Bob, since), 200, "{\"value\":[" + Audit("b1", "UserManagement", "Reset user password") + "]}");
        }

        /// <summary>
        /// grp-ops also holds User Administrator in Entra. Gus is in it; through PIM for Groups, Fiona and grp-oncall (Hank,
        /// and Ivy, who is disabled) can activate a membership, and Alice can activate ownership (not a membership).
        /// <paramref name="eligibleStatus"/> is what the Azure CLI's token gets for the PIM for Groups read.
        /// </summary>
        public void GroupsInEntra(int eligibleStatus = 200)
        {
            Set("GET", EntraDiscovery.AssignmentsPath + "?$skiptoken=p2", 200, "{\"value\":[" + EntraAssignment("ea-gone", EntraRoles.GlobalReader, Gone, "user") + "," +
                EntraAssignment("ea-ops", EntraRoles.UserAdministrator, GrpOps, "group") + "]}");
            var refused = """{"error":{"code":"UnauthorizedAccessException","message":"Attempted to perform an unauthorized operation."}}""";
            Set("GET", GraphDirectory.EligiblePath(GrpOps), eligibleStatus, eligibleStatus != 200 ? refused : $$$"""
                {"value":[{"id":"e1","accessId":"member","principalId":"{{{Fiona}}}","groupId":"{{{GrpOps}}}","memberType":"Direct","endDateTime":"2027-03-31T00:00:00Z"},
                          {"id":"e2","accessId":"owner","principalId":"{{{Alice}}}","groupId":"{{{GrpOps}}}","memberType":"Direct","endDateTime":null},
                          {"id":"e3","accessId":"member","principalId":"{{{GrpOnCall}}}","groupId":"{{{GrpOps}}}","memberType":"Direct","endDateTime":null}]}
                """);
            Set("GET", GraphDirectory.EligiblePath(GrpPlatform), eligibleStatus, eligibleStatus != 200 ? refused : """{"value":[]}""");
            Set("GET", GraphDirectory.MembersPath(GrpOnCall), 200, $$$"""{"value":[{"@odata.type":"#microsoft.graph.user","id":"{{{Hank}}}","displayName":"Hank","userPrincipalName":"hank@contoso.example","userType":"Member","accountEnabled":true},{"@odata.type":"#microsoft.graph.user","id":"{{{Ivy}}}","displayName":"Ivy","userPrincipalName":"ivy@contoso.example","userType":"Member","accountEnabled":false}]}""");
            var since = EntraDiscovery.DefaultAuditSince(DateTimeOffset.UtcNow, 30);
            var when = DateTimeOffset.UtcNow.AddDays(-AuditAgeDays).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
            string Audit(string id, string category, string activity) =>
                $$$"""{"id":"{{{id}}}","category":"{{{category}}}","activityDisplayName":"{{{activity}}}","activityDateTime":"{{{when}}}","result":"success","loggedByService":"Core Directory","targetResources":[{"id":"t1"}]}""";
            Set("GET", EntraDiscovery.AuditPath(GrpOps, since), 200, """{"value":[]}""");
            Set("GET", EntraDiscovery.AuditPath(Gus, since), 200, "{\"value\":[" + Audit("g1", "UserManagement", "Update user") + "]}");
            Set("GET", EntraDiscovery.AuditPath(Fiona, since), 200, "{\"value\":[" + Audit("f1", "GroupManagement", "Add member to group") + "]}");
            Set("GET", EntraDiscovery.AuditPath(Hank, since), 200, """{"value":[]}""");
        }

        /// <summary>The Graph lookups AccessDiscovery (and the script) make for every principal in the estate.</summary>
        public string FixtureJson()
        {
            var answers = new JsonObject();
            foreach (var (k, (status, body)) in _answers) answers[k] = new JsonObject { ["status"] = status, ["body"] = body };
            return new JsonObject
            {
                ["account"] = new JsonObject { ["tenantId"] = Tenant, ["user"] = new JsonObject { ["name"] = "user@contoso.example" } },
                ["answers"] = answers,
                ["graphStatus"] = GraphStatus,
                ["refused"] = Refused,
                ["directory"] = new JsonArray(Directory.Select(d => (JsonNode)new JsonObject { ["id"] = d.Id, ["coll"] = d.Coll, ["json"] = d.Json }).ToArray()),
            }.ToJsonString();
        }
    }

    /// <summary>A stand-in for the az CLI that answers GETs from the estate, fails the way az does, and logs every command.</summary>
    private const string FakeAz = """
        #!/usr/bin/env pwsh
        $ErrorActionPreference = 'Stop'
        Add-Content -LiteralPath '__LOG__' -Value ($args -join ' ')
        $estate = Get-Content -Raw -LiteralPath '__FIXTURE__' | ConvertFrom-Json -Depth 100 -AsHashtable
        $line = $args -join ' '
        if ($line -like 'account show*') { $estate.account | ConvertTo-Json -Depth 5; exit 0 }
        if ($line -like 'version*') { '{"azure-cli":"2.67.0"}'; exit 0 }
        if ($args[0] -eq 'rest' -and $args[2] -eq 'get') {
            $path = [Uri]::UnescapeDataString(([Uri]$args[4]).PathAndQuery)
            $a = $estate.answers["GET $path"]
            if (-not $a -and $path -match '^/v1\.0/(users|groups|servicePrincipals)\?\$filter=id in \((.*)\)&\$select=') {
                $coll = $Matches[1]; $ids = $Matches[2]
                if ($estate.graphStatus -ne 200) { $a = @{ status = $estate.graphStatus; body = $estate.refused } }
                else { $hits = @($estate.directory | Where-Object { $_.coll -eq $coll -and $ids.Contains($_.id) } | ForEach-Object { $_.json }); $a = @{ status = 200; body = '{"value":[' + ($hits -join ',') + ']}' } }
            }
            if (-not $a) { $a = @{ status = 404; body = '{"error":{"code":"ResourceNotFound","message":"not in the fake estate"}}' } }
            if ($a.status -eq 200) { [Console]::Out.WriteLine($a.body); exit 0 }
            $word = @{ 403 = 'Forbidden'; 404 = 'Not Found'; 400 = 'Bad Request' }[[int]$a.status]
            [Console]::Error.WriteLine("ERROR: $word($($a.body))"); exit 1
        }
        [Console]::Error.WriteLine("ERROR: fake az doesn't know: $line"); exit 2
        """;
}
