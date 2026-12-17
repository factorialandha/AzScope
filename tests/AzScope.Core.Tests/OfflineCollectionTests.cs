using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Core;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Offline;

namespace AzScope.Core.Tests;

/// <summary>
/// Offline collection: the generated script, its read-only promise, and an import that matches a live scan.
/// One small estate (<see cref="Estate"/>) serves a live scan, a recorded collection and a fake az CLI.
/// </summary>
public class OfflineCollectionTests
{
    private const string SubA = "11111111-1111-4111-8111-111111111111";
    private const string SubB = "22222222-2222-4222-8222-222222222222";
    private const string SubC = "33333333-3333-4333-8333-333333333333";
    private const string Tenant = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

    // ---------- the generated script ----------

    [Fact]
    public void The_script_holds_the_chosen_scope_and_only_read_only_commands()
    {
        var script = CollectionScript.PowerShell(new() { Subscription = SubA.ToUpperInvariant(), EffectiveState = true, FollowReferences = true });
        Assert.Contains($"[string]$Subscription = '{SubA}'", script);
        Assert.Contains("[switch]$EffectiveState = $true", script);
        Assert.Contains("[switch]$FollowReferences = $true", script);
        Assert.Contains("module = 'network'", script);
        Assert.Contains(DiscoveryService.GraphQuery, script);
        Assert.DoesNotContain("__", script.Replace("__TOOL", ""));   // every placeholder filled
        Assert.Contains("#Requires -Version 7.2", script);

        // Only GET and the Resource Graph POST through az rest, and only the three read actions through az network.
        var methods = System.Text.RegularExpressions.Regex.Matches(script, @"'--method', '(\w+)'").Select(m => m.Groups[1].Value).Distinct().Order();
        Assert.Equal(["get", "post"], methods);
        // POSTs through az rest: the Resource Graph query and the Network Manager admin rules list, both reads.
        Assert.Equal(3, System.Text.RegularExpressions.Regex.Matches(script, @"'--method', 'post'").Count);
        Assert.Contains("'--method', 'post', '--url', \"$Arm$summaryPath\", '--body', '{}'", script);
        Assert.Contains($"$PolicySummaryTemplate = '{DiscoveryService.PolicySummaryPath("{id}")}'", script);
        Assert.Contains("'--method', 'post', '--url', \"$Arm/providers/Microsoft.ResourceGraph/resources", script);
        Assert.Contains("'--method', 'post', '--url', \"$Arm$adminPath\", '--body', '{}'", script);
        Assert.Contains("$adminPath = [string]$v.id + \"/listNetworkManagerEffectiveSecurityAdminRules?api-version=$ApiNetwork\"", script);
        var network = System.Text.RegularExpressions.Regex.Matches(script, @"@\('network', '([\w-]+)', '([\w-]+)'").Select(m => $"{m.Groups[1].Value} {m.Groups[2].Value}").Order();
        Assert.Equal(["nic list-effective-nsg", "nic show-effective-route-table", "routeserver peering", "vnet-gateway list-learned-routes"], network);
        foreach (var verb in new[] { "create", "update", "delete", "set", "put", "patch", "reset", "start", "restart", "sharedkey", "listKeys" })
            Assert.DoesNotContain($"'{verb}'", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/sharedkey", script, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void The_standalone_script_has_no_choices_baked_in()
    {
        var script = CollectionScript.PowerShell(new());
        Assert.Contains("[string]$Subscription = ''", script);
        Assert.Contains("[string[]]$Subscriptions = @()", script);
        Assert.Contains("[switch]$EffectiveState = $false", script);
        Assert.Contains("[switch]$FollowReferences = $false", script);
        Assert.Contains("AzScope doesn't need to be installed", script);
    }

    [Fact]
    public void A_collection_from_another_module_is_refused()
    {
        var dir = Temp();
        try
        {
            WriteCollection(dir, [], new());
            var path = Path.Combine(dir, "manifest.json");
            File.WriteAllText(path, File.ReadAllText(path).Replace("\"format\":1", "\"format\":1,\"module\":\"rbac\""));
            var e = Assert.Throws<InvalidDataException>(() => OfflineImport.Load(dir));
            Assert.Contains("rbac collection", e.Message);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData(null, false, false)]
    [InlineData(SubA, true, true)]
    public void Every_az_command_in_the_script_is_a_read(string? sub, bool effective, bool follow)
    {
        var script = CollectionScript.PowerShell(new() { Subscription = sub, EffectiveState = effective, FollowReferences = follow });
        var code = string.Join("\n", script.Split('\n').Where(l => !l.TrimStart().StartsWith('#')));
        code = System.Text.RegularExpressions.Regex.Replace(code, @"<#.*?#>", "", System.Text.RegularExpressions.RegexOptions.Singleline);

        // Each way the script runs az: Invoke-Az / Invoke-Action with an argument list, or & az directly.
        var calls = new List<string>();
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(code, @"Invoke-(?:Az|Action)\b[^@\n]*@\(([^)]*)\)"))
            calls.Add(string.Join(" ", System.Text.RegularExpressions.Regex.Matches(m.Groups[1].Value, @"'([^']*)'|(\$[\w.()]+|""[^""]*"")").Select(t => t.Groups[1].Success ? t.Groups[1].Value : "<value>")));
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(code, @"&\s*az\s+([^\n|)]*)"))
            calls.Add(m.Groups[1].Value.Trim());
        // Invoke-Az's own pass-through runs only the argument lists checked here; it must be the only one.
        // ($passed is $AzArgs with batch-file quoting added, nothing else.)
        Assert.Single(calls, c => c.StartsWith("@passed"));
        calls.RemoveAll(c => c.StartsWith("@passed"));
        Assert.Contains("$passed = @($AzArgs | ForEach-Object { Protect-AzArg $_ })", code);
        var passThrough = 1;
        // No other way in: every "az" in the code is one of those call sites or the Get-Command check.
        var sites = System.Text.RegularExpressions.Regex.Matches(code, @"Invoke-Az @\(|Invoke-Action [^\n]*@\(|&\s*az\s").Count;
        Assert.Equal(sites, calls.Count + passThrough);
        Assert.DoesNotContain("Invoke-Expression", code);
        Assert.DoesNotContain("Start-Process", code);

        var allowed = new[]
        {
            @"^account show\b", @"^version\b",
            @"^rest --method get --url <value>$",
            @"^rest --method post --url <value> --body <value>$",      // the Resource Graph query, checked below
            @"^rest --method post --url <value> --body \{\}$",         // the admin rules list, checked below
            @"^network nic show-effective-route-table --ids <value>$", @"^network nic list-effective-nsg --ids <value>$",
            @"^network vnet-gateway list-learned-routes --ids <value>$",
            @"^network routeserver peering list-learned-routes --ids <value>$",
        };
        Assert.NotEmpty(calls);
        foreach (var c in calls)
        {
            Assert.True(allowed.Any(a => System.Text.RegularExpressions.Regex.IsMatch(c, a)), $"az {c} isn't on the read-only list");
            foreach (var verb in new[] { "create", "update", "delete", "set", "add", "remove", "start", "stop", "reset", "shared-key", "sharedkey", "listKeys", "put", "patch" })
                Assert.DoesNotMatch($@"(^|\s|-){verb}(\s|$)", c);
        }
        // The POSTs through az rest are the Resource Graph query and the admin rules list (reads).
        var posts = System.Text.RegularExpressions.Regex.Matches(code, @"'--method', '(\w+)', '--url', ""([^""]+)""").Select(m => (m.Groups[1].Value, m.Groups[2].Value)).ToList();
        Assert.All(posts, p => Assert.True(p.Item1 == "get" || p.Item2.StartsWith("$Arm/providers/Microsoft.ResourceGraph/resources?")
            || p.Item2 == "$Arm$adminPath" || p.Item2 == "$Arm$summaryPath", $"{p.Item1} {p.Item2}"));
        Assert.StartsWith("#Requires -Version 7.2\n<#\nRead-only. Makes no changes. Lists every az command it runs.", script);
        Assert.Contains("Write-Host (\"  az \" + ($AzArgs -join ' '))", script);
    }

    [Fact]
    public void The_script_refuses_names_that_could_inject_into_it()
    {
        Assert.Throws<ArgumentException>(() => CollectionScript.PowerShell(new() { Subscription = "sub-app-prod" }));
        Assert.Throws<ArgumentException>(() => CollectionScript.PowerShell(new() { Subscriptions = [SubA, "x'; Remove-Item -Recurse /'"] }));
        Assert.Throws<ArgumentException>(() => CollectionScript.PowerShell(new() { Subscription = SubA, Subscriptions = [SubB] }));
        var many = CollectionScript.PowerShell(new() { Subscriptions = [SubA, SubC] });
        Assert.Contains($"$Subscriptions = @('{SubA}', '{SubC}')", many);
        Assert.Contains("$Subscription = ''", many);
        Assert.Contains("$EffectiveState = $false", many);
    }

    // ---------- import from a recording of a live scan ----------

    [Fact]
    public async Task An_import_matches_a_live_scan_of_the_same_estate()
    {
        var opts = new ScanOptions { SingleSubscription = SubA, IncludeEffectiveState = true, FollowReferences = true };
        var estate = new Estate();
        var live = await LiveScan(estate, opts);

        // Record exactly what the live scan read, as the script would, then import that.
        var dir = Temp();
        try
        {
            WriteCollection(dir, estate.Recorded, new() { Subscription = SubA, EffectiveState = true, FollowReferences = true });
            var imported = await OfflineImport.ImportAsync(dir);
            AssertSameAnalysis(live, imported);
            Assert.Equal("user@contoso.example", imported.Meta.ScannedBy);
            Assert.Equal(new DateTimeOffset(2026, 11, 20, 9, 30, 0, TimeSpan.Zero), imported.Meta.TakenAt);
            Assert.StartsWith("Imported from an offline collection", imported.Meta.Warnings[0]);
            Assert.Contains(imported.Meta.Warnings, w => w.Contains("Only the tenant the Azure CLI is signed in to"));
            Assert.DoesNotContain(imported.Meta.Warnings, w => w.Contains("not in the collection"));
            Assert.Contains("Offline collection", imported.Meta.AuthMethod);

            // The estate exercises every stage: paging, references, hub detail, effective state and a refusal.
            var inv = imported.Inventory;
            Assert.Equal(["vnet-hub", "vnet-partner", "vnet-spoke"], inv.VirtualNetworks.Select(v => v.Name).Order());
            Assert.Single(inv.EffectiveRoutes);
            Assert.EndsWith("NIC-web-1", inv.EffectiveRoutes.Keys.Single());
            Assert.Empty(inv.EffectiveNsgs);
            Assert.Contains(imported.Meta.Warnings, w => w.StartsWith("Effective NSG rules were denied"));
            Assert.Single(inv.LearnedRoutes.Single(k => k.Key.Contains("virtualNetworkGateways")).Value);
            Assert.True(inv.VirtualHubs.Single(h => !h.IsRouteServer).RoutingIntentInternet);
            // Route Server: its peer, and the route the NVA advertised (once, though both router instances learned it).
            var routeServer = inv.VirtualHubs.Single(h => h.IsRouteServer);
            Assert.Equal(["10.0.4.4", "10.0.4.5"], routeServer.RouterIps);
            var nva = Assert.Single(routeServer.BgpPeers!);
            Assert.Equal(("10.0.5.4", 65001L), (nva.PeerIp, nva.PeerAsn!.Value));
            Assert.Equal("172.16.0.0/16", Assert.Single(inv.LearnedRoutes[nva.Id]).Network);
            Assert.DoesNotContain(imported.Findings, f => f.Code == "ROUTESERVER-ROUTES-UNKNOWN");
            Assert.Contains(inv.ExternalReferences, e => e.Id.EndsWith("lng-dc") && e.Reason == "no read access");
            Assert.Contains(inv.FirewallPolicies, p => p.Name == "fwp-parent");
            Assert.Contains(inv.IpGroups, g => g.Name == "ipg-dc");
            Assert.Equal(2, estate.Recorded.Count(c => c.Path.Contains("ResourceGraph")));   // two pages
            Assert.True(inv.PaasRead);
            Assert.Equal(3, inv.PaasServices.Count);
            Assert.Equal("always-https", inv.VirtualNetworks.Single(v => v.Name == "vnet-hub").AdminRules!.Single().Rule.Name);
            Assert.Empty(inv.VirtualNetworks.Single(v => v.Name == "vnet-spoke").AdminRules!);
            Assert.Null(inv.VirtualNetworks.Single(v => v.Name == "vnet-partner").AdminRules);
            // The hub's only public IP is the firewall's, which admin rules don't reach, so its Always Allow rule is not a finding.
            Assert.DoesNotContain(imported.Findings, f => f.Code == "AVNM-ALWAYS-ALLOW-INTERNET");
            Assert.NotNull(inv.VirtualNetworks.Single(v => v.Name == "vnet-hub").AdminRules);
            var sql = inv.PaasServices.Single(p => p.Name == "sql-app");
            Assert.True(sql.RulesRead);
            Assert.True(sql.AllowsAzureServices);
            Assert.Equal(["203.0.113.0-203.0.113.255"], sql.IpRules);
            Assert.Contains(imported.Findings, f => f.Code == "PAAS-PUBLIC-OPEN" && f.ResourceId == Estate.StA && f.Severity == Severity.High);
            Assert.True(inv.EntryPointsRead);
            Assert.True(inv.FlowLogsRead);
            Assert.True(inv.PoliciesRead);
            Assert.True(inv.DefenderRead);
            var rec = Assert.Single(inv.DefenderRecommendations);
            Assert.Equal(("Management ports should be closed on your virtual machines", "High"), (rec.Name, rec.Severity));
            var nsgPolicy = GuardrailPolicies.Describe(inv, "nsg", SubA);
            Assert.StartsWith("Enforced by Deny: Deny-Subnet-Without-Nsg (assignment Enforce network guardrails, 1 non-compliant)", nsgPolicy);
            Assert.Equal("Audited only: 83a86a26-fd1f-447c-b59d-e51f44264114 (assignment Security benchmark)", GuardrailPolicies.Describe(inv, "pip", SubA));
            // In the initiative but not in the compliance summary (nothing non-compliant): still named, effect unknown.
            Assert.Equal("Assigned (effect not known: no compliance data): Deny-MgmtPorts-From-Internet (assignment Enforce network guardrails)", GuardrailPolicies.Describe(inv, "mgmt", SubA));
            Assert.Equal("Fortinet FortiGate", NvaVendors.Of(inv.VirtualMachines.Single()));
            Assert.Equal((true, 30), (inv.FlowLogs.Single().Enabled, inv.FlowLogs.Single().RetentionDays));
            Assert.EndsWith("/vnet-hub", inv.FlowLogs.Single().TargetId);
            Assert.Contains(imported.Findings, f => f.Code == "ORIGIN-BYPASS" && f.ResourceId == Estate.WebA);
            // Per endpoint: the WAF covers www.contoso.example, not the endpoint's own domain that the same route answers on.
            var noWaf = Assert.Single(imported.Findings, f => f.Code == "FRONTDOOR-NO-WAF" && f.ResourceId == Estate.AfdA);
            Assert.Equal("Front Door afd-a endpoint ep-a has no WAF on afd-a.z01.azurefd.net", noWaf.Title);
            Assert.Contains("app-a.azurewebsites.net", noWaf.Detail);
            var afd = inv.FrontDoors.Single();
            Assert.True(afd.RoutesRead);
            Assert.Equal(["afd-a.z01.azurefd.net", "www.contoso.example"], afd.Endpoints.Single().Routes.Single().Domains.Select(d => d.Domain));
            // The deployment slot: read like its app, and open while its app sits behind Front Door.
            var slot = inv.WebApps.Single(w => w.IsSlot && w.ParentSiteId == Estate.WebA);
            Assert.Equal(("app-a/staging", Estate.WebA, true), (slot.Name, slot.ParentSiteId, slot.RulesRead));
            // A slot's private endpoint is listed on its site: app-b stays public, its slot is private and needs no read.
            Assert.Contains(imported.Findings, f => f.Code == "WEBAPP-PUBLIC-DIRECT" && f.ResourceId == Estate.WebB);
            Assert.DoesNotContain(estate.Recorded, c => c.Path.Contains("/slots/locked/"));
            Assert.DoesNotContain(imported.Findings, f => f.ResourceId.EndsWith("/slots/locked"));
            var slotFinding = Assert.Single(imported.Findings, f => f.Code == "WEBAPP-SLOT-OPEN");
            Assert.Contains("Production sits behind Front Door afd-a", slotFinding.Detail);
            // The private-endpoint app and the ILB ASE app need no config/web read, in the script as in the app.
            Assert.DoesNotContain(estate.Recorded, c => c.Path.Contains("/sites/app-pe/") || c.Path.Contains("/sites/app-ase/"));
            Assert.True(inv.AppServiceEnvironments.Single().Internal);
            Assert.DoesNotContain(imported.Findings, f => f.ResourceId.EndsWith("app-pe") || f.ResourceId.EndsWith("app-ase"));
            // DNS Private Resolver: the inbound IP, the rules and the VNet that uses them.
            Assert.Equal("10.0.3.4", inv.DnsResolvers.Single().Inbound.Single().PrivateIp);
            var rs = inv.DnsRulesets.Single();
            Assert.True(rs.DetailRead);
            Assert.Equal(["corp.contoso.local.", "partner.example."], rs.Rules.Select(r => r.Domain));
            Assert.Equal("192.168.10.5", rs.Rules[0].TargetsText);
            Assert.Single(rs.LinkedVnetIds);
            var dnsPublic = Assert.Single(imported.Findings, f => f.Code == "DNS-FORWARD-PUBLIC");
            Assert.Contains("partner.example", dnsPublic.Title);
            var index = new NetworkIndex(imported.Inventory);
            Assert.Contains("corp.contoso.local → 192.168.10.5", DnsResolution.Vnets(index).Single(v => v.VnetName == "vnet-spoke").Forwarding);
            var rows = DnsResolution.Rules(index);
            Assert.Equal("public IP", rows.Single(r => r.Domain == "partner.example").TargetsWhere);
            Assert.Equal("outside the scanned VNets", rows.Single(r => r.Domain == "corp.contoso.local").TargetsWhere);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task An_older_collection_without_flow_logs_raises_no_flow_log_findings()
    {
        var estate = new Estate();
        await LiveScan(estate, new ScanOptions { SingleSubscription = SubA });
        var dir = Temp();
        try
        {
            WriteCollection(dir, estate.Recorded.ToList(), new() { Subscription = SubA }, flowLogs: false, policies: false, defender: false);
            var snap = await OfflineImport.ImportAsync(dir);
            Assert.False(snap.Inventory.FlowLogsRead);
            Assert.Empty(snap.Inventory.FlowLogs);
            Assert.DoesNotContain(snap.Findings, f => f.Code == "FLOWLOG-MISSING");
            Assert.False(snap.Inventory.PoliciesRead);
            Assert.False(snap.Inventory.DefenderRead);
            Assert.Empty(snap.Inventory.DefenderRecommendations);
            Assert.Empty(snap.Inventory.PolicyRules);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task When_resource_graph_refuses_the_defender_query_the_scan_reads_each_subscription_and_the_import_matches()
    {
        var estate = new Estate { RefuseDefenderGraph = true };
        var live = await LiveScan(estate, new ScanOptions { DefenderGraphFrom = 1 });
        Assert.Single(live.Inventory.DefenderRecommendations);
        Assert.Contains(estate.Recorded, c => c.Query == "defender" && c.Status == 403);
        Assert.Contains(estate.Recorded, c => c.Path.Contains("/providers/Microsoft.Security/assessments"));
        var dir = Temp();
        try
        {
            WriteCollection(dir, estate.Recorded.ToList(), new(), defenderGraphFrom: 1);
            var imported = await OfflineImport.ImportAsync(dir);
            AssertSameAnalysis(live, imported);
            Assert.DoesNotContain(imported.Meta.Warnings, w => w.Contains("not in the collection"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task A_defender_query_with_a_failed_page_replays_as_refused_even_if_other_pages_were_read()
    {
        var path = $"/providers/Microsoft.ResourceGraph/resources?api-version={ApiVersions.ResourceGraph}";
        var replay = new ReplayHandler([
            new() { Method = "POST", Path = path, Status = 200, Query = "defender", Body = $$$$"""{"data":[{"id":"/subscriptions/{{{{SubA}}}}/x/providers/Microsoft.Security/assessments/a","subscriptionId":"{{{{SubA}}}}"}]}""" },
            new() { Method = "POST", Path = path, Status = 429, Query = "defender", Body = """{"error":{"code":"TooManyRequests","message":"x"}}""" },
        ]);
        using var http = new HttpClient(replay) { BaseAddress = new Uri("https://management.azure.com") };
        var resp = await http.PostAsync(path, new StringContent($$$$"""{"subscriptions":["{{{{SubA}}}}"],"query":"{{{{DiscoveryService.DefenderGraphQuery.Replace("'", "\u0027")}}}}","options":{}}"""));
        Assert.False(resp.IsSuccessStatusCode);
    }

    [Fact]
    public async Task An_older_collection_never_reads_defender_through_resource_graph()
    {
        // Collections made before the Resource Graph path have no defenderGraphFrom: the import lists each subscription, as they did.
        var estate = new Estate();
        var live = await LiveScan(estate, new ScanOptions());
        var dir = Temp();
        try
        {
            WriteCollection(dir, estate.Recorded.ToList(), new());
            var imported = await OfflineImport.ImportAsync(dir);
            AssertSameAnalysis(live, imported);
            Assert.Single(imported.Inventory.DefenderRecommendations);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task A_collection_made_under_the_old_product_name_still_imports()
    {
        var estate = new Estate();
        var live = await LiveScan(estate, new ScanOptions());
        var dir = Temp();
        try
        {
            WriteCollection(dir, estate.Recorded.ToList(), new(), tool: OfflineImport.LegacyFormatName);
            var imported = await OfflineImport.ImportAsync(dir);
            AssertSameAnalysis(live, imported);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task A_zip_imports_and_a_missing_read_is_reported_not_fatal()
    {
        var estate = new Estate();
        await LiveScan(estate, new ScanOptions { SingleSubscription = SubA, FollowReferences = true });
        var dir = Temp();
        var zip = dir + ".zip";
        try
        {
            // Drop the parent policy's read, as an older script would have.
            var calls = estate.Recorded.Where(c => !c.Path.Contains("fwp-parent?")).ToList();
            WriteCollection(dir, calls, new() { Subscription = SubA, FollowReferences = true });
            System.IO.Compression.ZipFile.CreateFromDirectory(dir, zip);
            var snap = await OfflineImport.ImportAsync(zip);
            Assert.Contains(snap.Inventory.ExternalReferences, e => e.Id.EndsWith("fwp-parent") && !e.Followed);
            Assert.Contains(snap.Meta.Warnings, w => w.Contains("1 read was not in the collection") && w.Contains("fwp-parent"));
            Assert.Contains(snap.Inventory.VirtualNetworks, v => v.Name == "vnet-partner");   // the rest was still followed
        }
        finally { Directory.Delete(dir, true); File.Delete(zip); }
    }

    [Fact]
    public async Task Resource_graph_pages_merge_and_keep_to_the_subscriptions_asked_for()
    {
        var calls = new List<RecordedCall>
        {
            new() { Method = "POST", Path = $"/providers/Microsoft.ResourceGraph/resources?api-version={ApiVersions.ResourceGraph}", Status = 200,
                    Body = $$$$"""{"data":[{"id":"/subscriptions/{{{{SubA}}}}/x/1","subscriptionId":"{{{{SubA}}}}"},{"id":"/subscriptions/{{{{SubC}}}}/x/2","subscriptionId":"{{{{SubC}}}}"}],"$skipToken":"p2"}""" },
            new() { Method = "POST", Path = $"/providers/Microsoft.ResourceGraph/resources?api-version={ApiVersions.ResourceGraph}", Status = 200,
                    Body = $$$$"""{"data":[{"id":"/subscriptions/{{{{SubA}}}}/x/3","subscriptionId":"{{{{SubA}}}}"}]}""" },
        };
        using var http = new HttpClient(new ReplayHandler(calls)) { BaseAddress = ArmClient.Endpoint };
        var resp = await http.PostAsync($"/providers/Microsoft.ResourceGraph/resources?api-version={ApiVersions.ResourceGraph}",
            new StringContent($$$$"""{"subscriptions":["{{{{SubA}}}}"],"options":{"$skipToken":null}}"""));
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        Assert.Equal(["/subscriptions/" + SubA + "/x/1", "/subscriptions/" + SubA + "/x/3"], doc.RootElement.GetProperty("data").EnumerateArray().Select(r => r.GetProperty("id").GetString()));
        Assert.False(doc.RootElement.TryGetProperty("$skipToken", out _));
    }

    [Fact]
    public void Something_else_is_refused_with_a_plain_reason()
    {
        var dir = Temp();
        try
        {
            File.WriteAllText(Path.Combine(dir, "manifest.json"), """{"format":1,"tool":"something else","calls":[]}""");
            Assert.Contains("isn't an AzScope offline collection", Assert.Throws<InvalidDataException>(() => OfflineImport.Load(dir)).Message);
            File.WriteAllText(Path.Combine(dir, "manifest.json"), """{"format":9,"tool":"AzScope offline collection","calls":[]}""");
            Assert.Contains("format 9", Assert.Throws<InvalidDataException>(() => OfflineImport.Load(dir)).Message);
            File.WriteAllText(Path.Combine(dir, "manifest.json"), """{"format":1,"tool":"AzScope offline collection","calls":[{"method":"GET","path":"/x","status":200,"file":"../../etc/passwd"}]}""");
            Assert.Contains("missing ../../etc/passwd", Assert.Throws<InvalidDataException>(() => OfflineImport.Load(dir)).Message);
        }
        finally { Directory.Delete(dir, true); }
    }

    // ---------- the real script against a fake az CLI (needs PowerShell 7 on PATH; CI installs it) ----------

    [Theory]
    [InlineData(true, true, false, false)]
    [InlineData(true, false, false, false)]
    [InlineData(false, false, false, false)]
    [InlineData(true, true, true, false)]
    [InlineData(false, false, true, false)]
    [InlineData(false, false, false, true)]
    [InlineData(true, false, true, true)]
    public async Task The_generated_script_run_against_a_fake_az_imports_the_same_as_a_live_scan(bool single, bool extras, bool standalone, bool defenderGraph)
    {
        var pwsh = FindPwsh();
        if (pwsh is null) return;   // PowerShell 7 isn't installed here; CI installs it so this runs there

        var estate = new Estate();
        // defenderGraph: Defender for Cloud through Resource Graph, as in a big tenant (here from one subscription).
        var scriptOpts = new CollectionScriptOptions { Subscription = single ? SubA : null, EffectiveState = extras, FollowReferences = extras, DefenderGraphFrom = defenderGraph ? 1 : null };
        var scanOpts = new ScanOptions { SingleSubscription = single ? SubA : null, IncludeEffectiveState = extras, FollowReferences = extras };
        if (defenderGraph) scanOpts.DefenderGraphFrom = 1;
        var live = await LiveScan(estate, scanOpts);

        var work = Temp();
        try
        {
            var bin = Directory.CreateDirectory(Path.Combine(work, "bin")).FullName;
            File.WriteAllText(Path.Combine(work, "estate.json"), estate.FixtureJson());
            // The real az is a separate process (az.cmd on Windows), so the fake must be one too. An az.ps1 would run
            // inside the collecting script, where its [Console] writes skip the pipeline and the script reads nothing.
            var fake = Path.Combine(bin, OperatingSystem.IsWindows() ? "az-fake.ps1" : "az");
            File.WriteAllText(fake, FakeAz.Replace("__FIXTURE__", Path.Combine(work, "estate.json")).Replace("__LOG__", Path.Combine(work, "az.log")));
            if (OperatingSystem.IsWindows())
                File.WriteAllText(Path.Combine(bin, "az.cmd"), $"@\"{pwsh}\" -NoProfile -NonInteractive -File \"%~dp0az-fake.ps1\" %*\r\n");
            else File.SetUnixFileMode(fake, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            // Standalone: the one published script, with no choices baked in, run with the choices as parameters.
            File.WriteAllText(Path.Combine(work, "collect.ps1"), CollectionScript.PowerShell(standalone ? new() : scriptOpts));
            List<string> args = ["-NoProfile", "-NonInteractive", "-File", Path.Combine(work, "collect.ps1"), "-OutDir", Path.Combine(work, "out")];
            if (standalone)
            {
                if (single) args.AddRange(["-Subscription", SubA.ToUpperInvariant()]);
                if (extras) args.AddRange(["-EffectiveState", "-FollowReferences"]);
                if (defenderGraph) args.AddRange(["-DefenderGraphFrom", "1"]);
            }

            var psi = new ProcessStartInfo(pwsh, args)
            {
                RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = work,
            };
            psi.Environment["PATH"] = bin + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH");
            psi.Environment["DOTNET_ROLL_FORWARD"] = "Major";   // pwsh installed as a .NET tool runs on whichever runtime is there
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync().WaitAsync(TimeSpan.FromMinutes(4));
            Assert.True(p.ExitCode == 0, $"The script failed ({p.ExitCode}):\n{await stdout}\n{await stderr}");
            Assert.True(File.Exists(Path.Combine(work, "out.zip")), await stdout);

            var imported = await OfflineImport.ImportAsync(Path.Combine(work, "out.zip"));
            AssertSameAnalysis(live, imported);
            Assert.DoesNotContain(imported.Meta.Warnings, w => w.Contains("not in the collection"));
            var rec = Assert.Single(imported.Inventory.DefenderRecommendations);
            Assert.Equal(("Management ports should be closed on your virtual machines", "High"), (rec.Name, rec.Severity));
            // Only unhealthy assessments, with only the fields read, are kept in the collection.
            var kept = string.Concat(Directory.GetFiles(Path.Combine(work, "out", "calls")).Select(File.ReadAllText));
            Assert.DoesNotContain("Healthy thing", kept);
            Assert.DoesNotContain("remediationDescription", kept);
            // The Enforce-Old-Net assignment leaves out the alz-corp management group, which subscription A sits under.
            Assert.DoesNotContain(imported.Inventory.PolicyRules, r => r.AssignmentId.EndsWith("/Enforce-Old-Net"));
            Assert.Equal(["alz-corp", "alz", Tenant], imported.Inventory.Subscriptions.Single(x => x.Id == SubA).ManagementGroups);

            // Read-only: the fake az saw only these commands.
            var log = File.ReadAllLines(Path.Combine(work, "az.log"));
            var graphScopes = log.Where(l => l.StartsWith("#graph ")).ToList();
            log = log.Where(l => !l.StartsWith('#')).ToArray();
            Assert.Equal(!defenderGraph, log.Any(l => l.Contains("/providers/Microsoft.Security/assessments")));
            Assert.All(log, l => Assert.Matches(@"^(account show|version|rest --method get --url https://management\.azure\.com/\S+|rest --method post --url https://management\.azure\.com/providers/Microsoft\.ResourceGraph/resources\S* --body @\S+|rest --method post --url https://management\.azure\.com/subscriptions/\S+/virtualNetworks/[^/\s]+/listNetworkManagerEffectiveSecurityAdminRules\?\S+ --body \{\}|rest --method post --url https://management\.azure\.com/subscriptions/[^/\s]+/providers/Microsoft\.PolicyInsights/policyStates/latest/summarize\?\S+ --body \{\}|network nic (show-effective-route-table|list-effective-nsg) --ids \S+|network vnet-gateway list-learned-routes --ids \S+|network routeserver peering list-learned-routes --ids \S+)( --only-show-errors -o json| -o json --only-show-errors)?$", l));
            Assert.DoesNotContain(log, l => l.Contains("sharedkey", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain("s3cr3t", string.Concat(Directory.GetFiles(Path.Combine(work, "out"), "*", SearchOption.AllDirectories).Select(File.ReadAllText)));
            if (single)
            {
                // Every read stays in the one subscription, except resources outside it that something in it points at,
                // which are read by id only when references are followed, and the initiatives assigned to it (read by id). Nothing is listed.
                Assert.All(log.Where(l => l.StartsWith("rest") || l.StartsWith("network")), l =>
                    Assert.True(l.Contains($"/subscriptions/{SubA}") || l.Contains("/providers/Microsoft.ResourceGraph/resources?")
                                || l.Contains("/providers/Microsoft.Authorization/policySetDefinitions/Enforce-Guardrails-Network?")
                                || (extras && l.Contains($"/subscriptions/{SubB}/resourceGroups/")), l));
                Assert.DoesNotContain(log, l => l.Contains("/tenants") || l.Contains("subscriptions?") || l.StartsWith("account list"));
                Assert.All(graphScopes, g => Assert.Equal($"#graph {SubA}", g));
                Assert.Equal(extras, log.Any(l => l.Contains(SubB)));
            }
            else Assert.All(graphScopes, g => Assert.Equal($"#graph {SubA},{SubC}", g));
            Assert.Equal(extras, log.Any(l => l.StartsWith("network")));
        }
        finally { Directory.Delete(work, true); }
    }

    [Fact]
    public async Task A_list_page_that_fails_is_reported_on_the_snapshot_not_dropped_silently()
    {
        var pwsh = FindPwsh();
        if (pwsh is null) return;

        var estate = new Estate();
        estate.SetAnswer("GET", $"/subscriptions?api-version={ApiVersions.Resources}&$skiptoken=pg=2", 403,
            """{"error":{"code":"AuthorizationFailed","message":"page two refused"}}""");
        var work = Temp();
        try
        {
            var bin = Directory.CreateDirectory(Path.Combine(work, "bin")).FullName;
            File.WriteAllText(Path.Combine(work, "estate.json"), estate.FixtureJson());
            var fake = Path.Combine(bin, OperatingSystem.IsWindows() ? "az-fake.ps1" : "az");
            File.WriteAllText(fake, FakeAz.Replace("__FIXTURE__", Path.Combine(work, "estate.json")).Replace("__LOG__", Path.Combine(work, "az.log")));
            if (OperatingSystem.IsWindows())
                File.WriteAllText(Path.Combine(bin, "az.cmd"), $"@\"{pwsh}\" -NoProfile -NonInteractive -File \"%~dp0az-fake.ps1\" %*\r\n");
            else File.SetUnixFileMode(fake, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            File.WriteAllText(Path.Combine(work, "collect.ps1"), CollectionScript.PowerShell(new CollectionScriptOptions()));
            var psi = new ProcessStartInfo(pwsh, ["-NoProfile", "-NonInteractive", "-File", Path.Combine(work, "collect.ps1"), "-OutDir", Path.Combine(work, "out")])
            {
                RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = work,
            };
            psi.Environment["PATH"] = bin + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH");
            psi.Environment["DOTNET_ROLL_FORWARD"] = "Major";
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync().WaitAsync(TimeSpan.FromMinutes(4));
            Assert.True(p.ExitCode == 0, $"The script failed ({p.ExitCode}):\n{await stdout}\n{await stderr}");

            // The page-two URL reached az whole (on Windows, through az.cmd), and its failure is on the snapshot.
            Assert.Contains(File.ReadAllLines(Path.Combine(work, "az.log")), l => l.Contains("&%24skiptoken=pg%3D2"));
            var imported = await OfflineImport.ImportAsync(Path.Combine(work, "out.zip"));
            Assert.Contains(imported.Meta.Warnings, w => w.StartsWith("Offline collection incomplete: Page 2 of /subscriptions?") && w.Contains("page two refused"));
            Assert.DoesNotContain(imported.Inventory.Subscriptions, s => s.Id.Equals(SubC, StringComparison.OrdinalIgnoreCase));
        }
        finally { Directory.Delete(work, true); }
    }

    // ---------- the standalone PowerShell report (scripts/network-report), with no AzScope installed ----------

    [Fact]
    public async Task The_standalone_report_scripts_collect_and_write_the_same_html_as_the_app()
    {
        var pwsh = FindPwsh();
        if (pwsh is null) return;

        var estate = new Estate();
        var work = Temp();
        try
        {
            // The folder a release publishes: the two report scripts, the collection script and lib\ with the engine.
            var folder = Directory.CreateDirectory(Path.Combine(work, "network-report")).FullName;
            var scripts = Path.Combine(RepoRoot(), "scripts", "network-report");
            foreach (var f in new[] { "New-NetworkReport.ps1", "Render-NetworkReport.ps1" })
                File.Copy(Path.Combine(scripts, f), Path.Combine(folder, f));
            File.WriteAllText(Path.Combine(folder, "collect-network.ps1"), CollectionScript.PowerShell(new CollectionScriptOptions()));
            var lib = Directory.CreateDirectory(Path.Combine(folder, "lib")).FullName;
            foreach (var dll in Directory.GetFiles(AppContext.BaseDirectory, "*.dll"))
            {
                var name = Path.GetFileName(dll);
                if (name.StartsWith("AzScope.Core.") && name != "AzScope.Core.dll") continue;   // the test assembly
                if (name.StartsWith("AzScope.") || name.StartsWith("Azure.") || name.StartsWith("Microsoft.Identity.")
                    || name.StartsWith("System.") || name == "Microsoft.Bcl.AsyncInterfaces.dll")
                    File.Copy(dll, Path.Combine(lib, name));
            }

            var bin = Directory.CreateDirectory(Path.Combine(work, "bin")).FullName;
            File.WriteAllText(Path.Combine(work, "estate.json"), estate.FixtureJson());
            var fake = Path.Combine(bin, OperatingSystem.IsWindows() ? "az-fake.ps1" : "az");
            File.WriteAllText(fake, FakeAz.Replace("__FIXTURE__", Path.Combine(work, "estate.json")).Replace("__LOG__", Path.Combine(work, "az.log")));
            if (OperatingSystem.IsWindows())
                File.WriteAllText(Path.Combine(bin, "az.cmd"), $"@\"{pwsh}\" -NoProfile -NonInteractive -File \"%~dp0az-fake.ps1\" %*\r\n");
            else File.SetUnixFileMode(fake, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            async Task<string> Run(params string[] extra)
            {
                var psi = new ProcessStartInfo(pwsh, ["-NoProfile", "-NonInteractive", "-File", Path.Combine(folder, "New-NetworkReport.ps1"), .. extra])
                {
                    RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = work,
                };
                psi.Environment["PATH"] = bin + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH");
                psi.Environment["DOTNET_ROLL_FORWARD"] = "Major";
                using var p = Process.Start(psi)!;
                var stdout = p.StandardOutput.ReadToEndAsync();
                var stderr = p.StandardError.ReadToEndAsync();
                await p.WaitForExitAsync().WaitAsync(TimeSpan.FromMinutes(4));
                Assert.True(p.ExitCode == 0, $"The report script failed ({p.ExitCode}):\n{await stdout}\n{await stderr}");
                return await stdout;
            }

            // Collect and report in one go.
            var said = await Run("-Subscription", SubA, "-OutDir", Path.Combine(work, "out"), "-Html", Path.Combine(work, "report.html"));
            Assert.Contains("Report engine ready", said);
            Assert.True(File.Exists(Path.Combine(work, "out.zip")), said);
            var imported = await OfflineImport.ImportAsync(Path.Combine(work, "out.zip"));
            Assert.Equal(HtmlReport.Render(imported), File.ReadAllText(Path.Combine(work, "report.html")));

            // The same collection again, offline, gives the same page.
            var log = File.ReadAllLines(Path.Combine(work, "az.log"));
            await Run("-FromZip", Path.Combine(work, "out.zip"), "-Html", Path.Combine(work, "again.html"));
            Assert.Equal(File.ReadAllText(Path.Combine(work, "report.html")), File.ReadAllText(Path.Combine(work, "again.html")));
            Assert.Equal(log, File.ReadAllLines(Path.Combine(work, "az.log")));   // -FromZip ran no az command

            // Read-only: only the collection script's reads reached az.
            Assert.All(log.Where(l => !l.StartsWith('#')), l =>
                Assert.Matches(@"^(account show|version|rest --method get --url \S+|rest --method post --url https://management\.azure\.com/providers/Microsoft\.ResourceGraph/resources\S* --body @\S+|rest --method post --url https://management\.azure\.com/subscriptions/[^/\s]+/providers/Microsoft\.PolicyInsights/policyStates/latest/summarize\?\S+ --body \{\})( --only-show-errors -o json| -o json --only-show-errors)?$", l));
        }
        finally { Directory.Delete(work, true); }
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "AzScope.slnx"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("The repository root (AzScope.slnx) was not found.");
    }

    private static string? FindPwsh()
    {
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
            foreach (var name in new[] { "pwsh", "pwsh.exe" })
                if (dir.Length > 0 && File.Exists(Path.Combine(dir, name))) return Path.Combine(dir, name);
        return null;
    }

    // ---------- progress for the scan progress bar ----------

    private sealed class Collect : IProgress<ScanProgress>
    {
        public readonly List<ScanProgress> Items = [];
        public void Report(ScanProgress value) { lock (Items) Items.Add(value); }
    }

    [Fact]
    public async Task A_scan_reports_steps_in_order_with_a_percentage_that_only_rises_to_100()
    {
        var steps = new Collect();
        var opts = new ScanOptions { SingleSubscription = SubA, IncludeEffectiveState = true, FollowReferences = true };
        using (var arm = new ArmClient(new User(), opts.SingleSubscription, inner: new LiveHandler(new Estate())))
            await new DiscoveryService(arm, null, steps).ScanAsync(opts);

        Assert.NotEmpty(steps.Items);
        Assert.Equal(ScanStage.Scope, steps.Items[0].Stage);
        Assert.Equal(ScanStage.Done, steps.Items[^1].Stage);
        Assert.Equal(100, steps.Items[^1].Percent);
        for (int i = 1; i < steps.Items.Count; i++)
        {
            Assert.True(steps.Items[i].Percent >= steps.Items[i - 1].Percent, $"percent fell at {steps.Items[i].Detail}");
            Assert.True(steps.Items[i].Stage >= steps.Items[i - 1].Stage, $"stage went back at {steps.Items[i].Detail}");
        }
        Assert.Contains(steps.Items, p => p.Stage == ScanStage.EffectiveState);
        Assert.All(steps.Items.Where(p => p.Stage != ScanStage.Done), p => Assert.Equal(7, p.StepCount));
    }

    [Fact]
    public async Task Without_effective_state_the_scan_has_six_steps_and_an_import_reports_them_too()
    {
        var opts = new ScanOptions { SingleSubscription = SubA };
        var estate = new Estate();
        await LiveScan(estate, opts);
        var dir = Temp();
        try
        {
            WriteCollection(dir, estate.Recorded, new() { Subscription = SubA });
            var steps = new Collect();
            await OfflineImport.ImportAsync(dir, steps: steps);
            Assert.DoesNotContain(steps.Items, p => p.Stage == ScanStage.EffectiveState);
            Assert.All(steps.Items.Where(p => p.Stage != ScanStage.Done), p => Assert.Equal(6, p.StepCount));
            Assert.Equal("Step 1 of 6 · Finding subscriptions", steps.Items[0].StepText);
            Assert.Equal(100, steps.Items[^1].Percent);
        }
        finally { Directory.Delete(dir, true); }
    }

    // ---------- helpers ----------

    private static string Temp() => Directory.CreateTempSubdirectory("azscope-offline-").FullName;

    private static async Task<Snapshot> LiveScan(Estate estate, ScanOptions opts)
    {
        using var arm = new ArmClient(new User(), opts.SingleSubscription, inner: new LiveHandler(estate));
        return await new DiscoveryService(arm).ScanAsync(opts);
    }

    [Fact]
    public async Task A_collection_from_before_front_door_routes_keeps_the_profile_level_waf_view()
    {
        // An older script read security policies at the old version and no routes or custom domains.
        var opts = new ScanOptions { SingleSubscription = SubA, ReadFrontDoorRoutes = false };
        var estate = new Estate();
        var live = await LiveScan(estate, opts);
        Assert.DoesNotContain(estate.Recorded, c => c.Path.Contains("/routes?") || c.Path.Contains("/customDomains?") || c.Path.Contains(ApiVersions.CdnRoutes));
        var dir = Temp();
        try
        {
            WriteCollection(dir, estate.Recorded, new() { Subscription = SubA }, frontDoorRoutes: false);
            var imported = await OfflineImport.ImportAsync(dir);
            AssertSameAnalysis(live, imported);
            Assert.DoesNotContain(imported.Meta.Warnings, w => w.Contains("not in the collection"));
            var afd = imported.Inventory.FrontDoors.Single();
            Assert.False(afd.RoutesRead);
            // The profile has a WAF policy, so the profile-level view raises no finding: none, rather than a guessed one.
            Assert.DoesNotContain(imported.Findings, f => f.Code.StartsWith("FRONTDOOR-"));
        }
        finally { Directory.Delete(dir, true); }
    }

    private static void AssertSameAnalysis(Snapshot live, Snapshot imported)
    {
        string J(object o) => JsonSerializer.Serialize(o, Snapshot.Json);
        Assert.Equal(J(live.Inventory), J(imported.Inventory));
        Assert.Equal(J(live.Paths), J(imported.Paths));
        Assert.Equal(J(live.Findings), J(imported.Findings));
        Assert.Equal(J(live.Meta.Scope), J(imported.Meta.Scope));
        Assert.All(live.Meta.Warnings, w => Assert.Contains(w, imported.Meta.Warnings));
        Assert.NotEmpty(imported.Inventory.VirtualNetworks);
    }

    private static void WriteCollection(string dir, List<RecordedCall> calls, CollectionScriptOptions o, bool flowLogs = true, bool policies = true, bool defender = true, bool frontDoorRoutes = true, int? defenderGraphFrom = null, string? tool = null)
    {
        Directory.CreateDirectory(Path.Combine(dir, "calls"));
        var index = new JsonArray();
        for (int i = 0; i < calls.Count; i++)
        {
            var file = $"calls/{i + 1:D5}.json";
            File.WriteAllText(Path.Combine(dir, file), calls[i].Body);
            index.Add(new JsonObject { ["method"] = calls[i].Method, ["path"] = calls[i].Path, ["status"] = calls[i].Status, ["file"] = file, ["query"] = calls[i].Query });
        }
        var manifest = new JsonObject
        {
            ["format"] = 1, ["tool"] = tool ?? OfflineImport.FormatName, ["collectedAt"] = "2026-11-20T09:30:00Z", ["user"] = "user@contoso.example",
            ["tenantId"] = Tenant, ["azCliVersion"] = "2.67.0", ["subscription"] = o.Subscription ?? "",
            ["subscriptions"] = new JsonArray(o.Subscriptions.Select(s => (JsonNode)s).ToArray()),
            ["effectiveState"] = o.EffectiveState, ["followReferences"] = o.FollowReferences, ["paas"] = true, ["entryPoints"] = true, ["flowLogs"] = flowLogs, ["policies"] = policies, ["defender"] = defender, ["defenderGraphFrom"] = defenderGraphFrom, ["adminRules"] = o.EffectiveState, ["frontDoorRoutes"] = frontDoorRoutes, ["calls"] = index,
        };
        File.WriteAllText(Path.Combine(dir, "manifest.json"), manifest.ToJsonString());
    }

    private sealed class User : TokenCredential
    {
        private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        private static string Jwt => $"{B64("{\"alg\":\"none\"}")}.{B64($"{{\"upn\":\"user@contoso.example\",\"tid\":\"{Tenant}\",\"scp\":\"user_impersonation\"}}")}.sig";
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) => new(Jwt, DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }

    /// <summary>Answers a live scan from the estate and records every exchange, as the script would.</summary>
    private sealed class LiveHandler(Estate estate) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.PathAndQuery;
            string? query = null;
            var (status, body) = request.Method == HttpMethod.Post && path.Contains("ResourceGraph")
                ? estate.Graph(await request.Content!.ReadAsStringAsync(ct), out query)
                : estate.Answer(request.Method.Method, path);
            lock (estate.Recorded) estate.Recorded.Add(new RecordedCall { Method = request.Method.Method, Path = path, Status = status, Body = body, Query = query });
            return new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }
    }

    /// <summary>
    /// A hub and spoke in subscription A, with a peering, a parent firewall policy and an IP group in subscription B
    /// (readable only by id), subscription C visible but empty, two pages of subscriptions and of Resource Graph rows,
    /// effective routes allowed, effective NSG rules refused, and BGP-learned routes from the gateway.
    /// </summary>
    private sealed class Estate
    {
        public List<RecordedCall> Recorded { get; } = [];
        private const string N = ApiVersions.Network;
        private static string RgA(string type, string name) => $"/subscriptions/{SubA}/resourceGroups/rg-net/providers/Microsoft.Network/{type}/{name}";
        private static string RgB(string type, string name) => $"/subscriptions/{SubB}/resourceGroups/rg-shared/providers/Microsoft.Network/{type}/{name}";

        private static string Ref(string id) => $$$$"""{"id":"{{{{id}}}}"}""";
        private static string Row(string sub, string id, string type, string props, string sku = "null") =>
            $$$$"""{"id":"{{{{id}}}}","name":"{{{{id.Split('/')[^1]}}}}","type":"{{{{type}}}}","location":"uksouth","subscriptionId":"{{{{sub}}}}","sku":{{{{sku}}}},"properties":{{{{props}}}}}""";
        private static string Resource(string id, string type, string props) =>
            $$$$"""{"id":"{{{{id}}}}","name":"{{{{id.Split('/')[^1]}}}}","type":"{{{{type}}}}","location":"uksouth","properties":{{{{props}}}}}""";

        private readonly List<string> _rows =
        [
            Row(SubA, RgA("virtualNetworks", "vnet-hub"), "microsoft.network/virtualnetworks",
                $$$$"""{"addressSpace":{"addressPrefixes":["10.0.0.0/16"]},"subnets":[{"id":"{{{{RgA("virtualNetworks", "vnet-hub")}}}}/subnets/AzureFirewallSubnet","name":"AzureFirewallSubnet","properties":{"addressPrefix":"10.0.1.0/26"}},{"id":"{{{{RgA("virtualNetworks", "vnet-hub")}}}}/subnets/GatewaySubnet","name":"GatewaySubnet","properties":{"addressPrefix":"10.0.2.0/27"}}],"virtualNetworkPeerings":[{"id":"{{{{RgA("virtualNetworks", "vnet-hub")}}}}/virtualNetworkPeerings/to-spoke","name":"to-spoke","properties":{"remoteVirtualNetwork":{{{{Ref(RgA("virtualNetworks", "vnet-spoke"))}}}},"peeringState":"Connected","allowForwardedTraffic":true,"allowGatewayTransit":true,"remoteAddressSpace":{"addressPrefixes":["10.1.0.0/16"]}}},{"id":"{{{{RgA("virtualNetworks", "vnet-hub")}}}}/virtualNetworkPeerings/to-partner","name":"to-partner","properties":{"remoteVirtualNetwork":{{{{Ref(RgB("virtualNetworks", "vnet-partner"))}}}},"peeringState":"Connected","remoteAddressSpace":{"addressPrefixes":["10.60.0.0/16"]}}}]}"""),
            Row(SubA, RgA("virtualNetworks", "vnet-spoke"), "microsoft.network/virtualnetworks",
                $$$$"""{"addressSpace":{"addressPrefixes":["10.1.0.0/16"]},"subnets":[{"id":"{{{{RgA("virtualNetworks", "vnet-spoke")}}}}/subnets/snet-web","name":"snet-web","properties":{"addressPrefix":"10.1.1.0/24","networkSecurityGroup":{{{{Ref(RgA("networkSecurityGroups", "nsg-web"))}}}},"routeTable":{{{{Ref(RgA("routeTables", "rt-web"))}}}},"ipConfigurations":[{"id":"a"},{"id":"b"}]}}],"virtualNetworkPeerings":[{"id":"{{{{RgA("virtualNetworks", "vnet-spoke")}}}}/virtualNetworkPeerings/to-hub","name":"to-hub","properties":{"remoteVirtualNetwork":{{{{Ref(RgA("virtualNetworks", "vnet-hub"))}}}},"peeringState":"Connected","allowForwardedTraffic":true,"useRemoteGateways":true,"remoteAddressSpace":{"addressPrefixes":["10.0.0.0/16"]}}}]}"""),
            Row(SubA, RgA("networkSecurityGroups", "nsg-web"), "microsoft.network/networksecuritygroups",
                """{"securityRules":[{"name":"allow-https","properties":{"priority":100,"direction":"Inbound","access":"Allow","protocol":"Tcp","sourceAddressPrefix":"Internet","sourcePortRange":"*","destinationAddressPrefix":"*","destinationPortRange":"443"}}],"defaultSecurityRules":[]}"""),
            Row(SubA, RgA("routeTables", "rt-web"), "microsoft.network/routetables",
                """{"routes":[{"name":"default","properties":{"addressPrefix":"0.0.0.0/0","nextHopType":"VirtualAppliance","nextHopIpAddress":"10.0.1.4"}}],"disableBgpRoutePropagation":true}"""),
            Row(SubA, RgA("azureFirewalls", "afw-hub"), "microsoft.network/azurefirewalls",
                $$$$"""{"sku":{"name":"AZFW_VNet","tier":"Standard"},"firewallPolicy":{{{{Ref(RgA("firewallPolicies", "fwp-child"))}}}},"ipConfigurations":[{"name":"cfg","properties":{"privateIPAddress":"10.0.1.4","subnet":{{{{Ref(RgA("virtualNetworks", "vnet-hub") + "/subnets/AzureFirewallSubnet")}}}},"publicIPAddress":{{{{Ref(RgA("publicIPAddresses", "pip-afw"))}}}}}}]}"""),
            Row(SubA, RgA("firewallPolicies", "fwp-child"), "microsoft.network/firewallpolicies",
                $$$$"""{"basePolicy":{{{{Ref(RgB("firewallPolicies", "fwp-parent"))}}}},"threatIntelMode":"Alert"}"""),
            Row(SubA, RgA("publicIPAddresses", "pip-afw"), "microsoft.network/publicipaddresses",
                """{"ipAddress":"20.0.0.10","publicIPAllocationMethod":"Static"}""", """{"name":"Standard"}"""),
            Row(SubA, RgA("virtualNetworkGateways", "vpngw"), "microsoft.network/virtualnetworkgateways",
                $$$$"""{"gatewayType":"Vpn","vpnType":"RouteBased","enableBgp":true,"sku":{"name":"VpnGw1"},"ipConfigurations":[{"name":"cfg","properties":{"subnet":{{{{Ref(RgA("virtualNetworks", "vnet-hub") + "/subnets/GatewaySubnet")}}}}}}]}"""),
            Row(SubA, RgA("connections", "cn-dc"), "microsoft.network/connections",
                $$$$"""{"connectionType":"IPsec","connectionStatus":"Connected","virtualNetworkGateway1":{{{{Ref(RgA("virtualNetworkGateways", "vpngw"))}}}},"localNetworkGateway2":{{{{Ref(RgB("localNetworkGateways", "lng-dc"))}}}},"sharedKey":"s3cr3t"}"""),
            Row(SubA, RgA("networkInterfaces", "nic-web-2"), "microsoft.network/networkinterfaces",
                $$$$"""{"virtualMachine":{{{{Ref($"/subscriptions/{SubA}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-web-2")}}}},"ipConfigurations":[{"name":"ip","properties":{"privateIPAddress":"10.1.1.5","subnet":{{{{Ref(RgA("virtualNetworks", "vnet-spoke") + "/subnets/snet-web")}}}}}}]}"""),
            Row(SubA, RgA("networkInterfaces", "NIC-web-1"), "microsoft.network/networkinterfaces",
                $$$$"""{"virtualMachine":{{{{Ref($"/subscriptions/{SubA}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-web-1")}}}},"ipConfigurations":[{"name":"ip","properties":{"privateIPAddress":"10.1.1.4","subnet":{{{{Ref(RgA("virtualNetworks", "vnet-spoke") + "/subnets/snet-web")}}}}}}]}"""),
            Row(SubA, RgA("virtualHubs", "vhub"), "microsoft.network/virtualhubs", """{"addressPrefix":"10.200.0.0/24"}"""),
            // PaaS public endpoints: an open storage account, a SQL server whose rules are a separate read, a private Key Vault.
            Row(SubA, StA, "microsoft.storage/storageaccounts",
                """{"publicNetworkAccess":"Enabled","allowBlobPublicAccess":true,"networkAcls":{"defaultAction":"Allow","ipRules":[],"virtualNetworkRules":[]}}""", """{"name":"Standard_LRS"}"""),
            Row(SubA, SqlA, "microsoft.sql/servers", """{"publicNetworkAccess":"Enabled","privateEndpointConnections":[{"id":"pe1"}]}"""),
            Row(SubA, $"/subscriptions/{SubA}/resourceGroups/rg-data/providers/Microsoft.KeyVault/vaults/kv-app", "microsoft.keyvault/vaults",
                """{"publicNetworkAccess":"Disabled","networkAcls":{"defaultAction":"Deny"}}"""),
            // Web entry points: an App Service app whose access restrictions are a separate read, and a Front Door profile.
            Row(SubA, WebA, "microsoft.web/sites", """{"publicNetworkAccess":"Enabled","defaultHostName":"app-a.azurewebsites.net","hostNames":["app-a.azurewebsites.net"]}"""),
            Row(SubA, AfdA, "microsoft.cdn/profiles", "{}", """{"name":"Premium_AzureFrontDoor"}"""),
            Row(SubA, WafA, "microsoft.network/frontdoorwebapplicationfirewallpolicies", """{"policySettings":{"mode":"Prevention","enabledState":"Enabled"}}"""),
            // app-b has public access unset and only a slot's private endpoint (group id sites-locked): it is public, and needs
            // config/web. Its slot "locked", with access unset, is private through that endpoint and needs none.
            Row(SubA, WebB, "microsoft.web/sites", """{"defaultHostName":"app-b.azurewebsites.net","privateEndpointConnections":[{"id":"pe-locked","properties":{"groupIds":["sites-locked"]}}]}"""),
            Row(SubA, WebB + "/slots/locked", "microsoft.web/sites/slots", """{"defaultHostName":"app-b-locked.azurewebsites.net"}"""),
            // A deployment slot of app-a, with its own (open) access restrictions.
            Row(SubA, WebA + "/slots/staging", "microsoft.web/sites/slots", """{"publicNetworkAccess":"Enabled","defaultHostName":"app-a-staging.azurewebsites.net","hostNames":["app-a-staging.azurewebsites.net"]}"""),
            // Neither of these needs config/web: a private endpoint with public access unset, and an app in an ILB ASE.
            Row(SubA, $"/subscriptions/{SubA}/resourceGroups/rg-web/providers/Microsoft.Web/sites/app-pe", "microsoft.web/sites",
                """{"defaultHostName":"app-pe.azurewebsites.net","privateEndpointConnections":[{"id":"pe1"}]}"""),
            Row(SubA, AseA, "microsoft.web/hostingenvironments", """{"internalLoadBalancingMode":"Web, Publishing"}"""),
            Row(SubA, $"/subscriptions/{SubA}/resourceGroups/rg-web/providers/Microsoft.Web/sites/app-ase", "microsoft.web/sites",
                $$$$"""{"publicNetworkAccess":"Enabled","defaultHostName":"app-ase.ase-int.appserviceenvironment.net","hostingEnvironmentProfile":{{{{Ref(AseA)}}}}}"""),
            // A Route Server in the hub with one NVA peer.
            Row(SubA, RgA("virtualHubs", "rs-hub"), "microsoft.network/virtualhubs", """{"virtualRouterIps":["10.0.4.4","10.0.4.5"],"virtualRouterAsn":65515}"""),
            // DNS Private Resolver in the hub, and a ruleset the spoke uses.
            Row(SubA, RgA("dnsResolvers", "dnspr"), "microsoft.network/dnsresolvers", $$$$"""{"virtualNetwork":{{{{Ref(RgA("virtualNetworks", "vnet-hub"))}}}}}"""),
            Row(SubA, RgA("dnsForwardingRulesets", "dnsfrs"), "microsoft.network/dnsforwardingrulesets",
                $$$$"""{"dnsResolverOutboundEndpoints":[{{{{Ref(RgA("dnsResolvers", "dnspr") + "/outboundEndpoints/out")}}}}]}"""),
            // A marketplace appliance VM (the query keeps only its image and plan).
            Row(SubA, $"/subscriptions/{SubA}/resourceGroups/rg-hub/providers/Microsoft.Compute/virtualMachines/vm-fgt", "microsoft.compute/virtualmachines",
                """{"imageReference":{"publisher":"fortinet","offer":"fortinet_fortigate-vm_v5","sku":"fortinet_fg-vm"},"plan":{"publisher":"fortinet","product":"fortinet_fortigate-vm_v5"}}"""),
            // Subscription A itself (resourcecontainers), under alz-corp, under alz, under the tenant root group.
            $$$$"""{"id":"/subscriptions/{{{{SubA}}}}","name":"{{{{SubA}}}}","type":"microsoft.resources/subscriptions","location":"","subscriptionId":"{{{{SubA}}}}","sku":null,"properties":{"managementGroupAncestorsChain":[{"name":"alz-corp","displayName":"Corp"},{"name":"alz","displayName":"ALZ"},{"name":"{{{{Tenant}}}}","displayName":"Tenant Root Group"}]}}""",
            // A VNet flow log on the hub.
            Row(SubA, RgA("networkWatchers", "nw-uks") + "/flowLogs/fl-hub", "microsoft.network/networkwatchers/flowlogs",
                $$$$"""{"targetResourceId":"{{{{RgA("virtualNetworks", "vnet-hub")}}}}","enabled":true,"retentionPolicy":{"days":30,"enabled":true}}"""),
        ];

        /// <summary>Resource Graph's securityresources rows for the Defender query (already only the unhealthy ones, as projected).</summary>
        private readonly List<string> _defenderRows =
        [
            $$$$"""{"id":"/subscriptions/{{{{SubA}}}}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-web-1/providers/Microsoft.Security/assessments/a1","subscriptionId":"{{{{SubA}}}}","resourceId":"/subscriptions/{{{{SubA}}}}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-web-1","displayName":"Management ports should be closed on your virtual machines","severity":"High"}""",
        ];

        public static readonly string AseA = $"/subscriptions/{SubA}/resourceGroups/rg-web/providers/Microsoft.Web/hostingEnvironments/ase-int";

        public static readonly string WebA = $"/subscriptions/{SubA}/resourceGroups/rg-web/providers/Microsoft.Web/sites/app-a";
        public static readonly string AfdA = $"/subscriptions/{SubA}/resourceGroups/rg-web/providers/Microsoft.Cdn/profiles/afd-a";
        public static readonly string WebB = $"/subscriptions/{SubA}/resourceGroups/rg-web/providers/Microsoft.Web/sites/app-b";
        public static readonly string WafA = $"/subscriptions/{SubA}/resourceGroups/rg-web/providers/Microsoft.Network/frontdoorWebApplicationFirewallPolicies/wafprod";
        public static readonly string StA = $"/subscriptions/{SubA}/resourceGroups/rg-data/providers/Microsoft.Storage/storageAccounts/stappdata";
        public static readonly string SqlA = $"/subscriptions/{SubA}/resourceGroups/rg-data/providers/Microsoft.Sql/servers/sql-app";

        private readonly Dictionary<string, (int, string)> _answers = new(StringComparer.OrdinalIgnoreCase);

        public Estate()
        {
            void Get(string path, int status, string body) => _answers[$"GET {path}"] = (status, body);
            void Post(string path, int status, string body) => _answers[$"POST {path}"] = (status, body);
            const string R = ApiVersions.Resources;
            Get($"/subscriptions/{SubA}?api-version={R}", 200, $$$$"""{"subscriptionId":"{{{{SubA}}}}","displayName":"sub-a","tenantId":"{{{{Tenant}}}}","state":"Enabled"}""");
            Get($"/tenants?api-version={R}", 200, $$$$"""{"value":[{"tenantId":"{{{{Tenant}}}}"}]}""");
            Get($"/subscriptions?api-version={R}", 200, $$$$"""{"value":[{"subscriptionId":"{{{{SubA}}}}","displayName":"sub-a","tenantId":"{{{{Tenant}}}}","state":"Enabled"}],"nextLink":"https://management.azure.com/subscriptions?api-version={{{{R}}}}&%24skiptoken=pg%3D2"}""");
            Get($"/subscriptions?api-version={R}&$skiptoken=pg=2", 200, $$$$"""{"value":[{"subscriptionId":"{{{{SubC}}}}","displayName":"sub-c","tenantId":"{{{{Tenant}}}}","state":"Enabled"}]}""");
            foreach (var s in new[] { SubA, SubC })
                Get($"/subscriptions/{s}/providers/Microsoft.Authorization/permissions?api-version={ApiVersions.Authorization}", 200,
                    """{"value":[{"actions":["*/read","Microsoft.Network/networkInterfaces/effectiveRouteTable/action"],"notActions":[]}]}""");
            Get($"{RgA("firewallPolicies", "fwp-child")}/ruleCollectionGroups?api-version={N}", 200,
                $$$$"""{"value":[{"id":"{{{{RgA("firewallPolicies", "fwp-child")}}}}/ruleCollectionGroups/rcg","name":"rcg","properties":{"priority":200,"ruleCollections":[{"ruleCollectionType":"FirewallPolicyFilterRuleCollection","name":"net","priority":100,"action":{"type":"Allow"},"rules":[{"ruleType":"NetworkRule","name":"to-dc","ipProtocols":["TCP"],"sourceAddresses":["10.1.0.0/16"],"destinationIpGroups":["{{{{RgB("ipGroups", "ipg-dc")}}}}"],"destinationPorts":["443"]}]}]}}]}""");
            Get($"{RgA("virtualHubs", "vhub")}/hubVirtualNetworkConnections?api-version={N}", 200,
                $$$$"""{"value":[{"name":"c1","properties":{"remoteVirtualNetwork":{{{{Ref(RgA("virtualNetworks", "vnet-spoke"))}}}}}}]}""");
            Get($"{RgA("virtualHubs", "vhub")}/routingIntent?api-version={N}", 200,
                """{"value":[{"name":"ri","properties":{"routingPolicies":[{"name":"internet","destinations":["Internet"]}]}}]}""");
            // Subscription B: read by id only.
            Get($"{RgB("virtualNetworks", "vnet-partner")}?api-version={N}", 200, Resource(RgB("virtualNetworks", "vnet-partner"), "Microsoft.Network/virtualNetworks",
                """{"addressSpace":{"addressPrefixes":["10.60.0.0/16"]},"subnets":[],"virtualNetworkPeerings":[]}"""));
            Get($"{RgB("firewallPolicies", "fwp-parent")}?api-version={N}", 200, Resource(RgB("firewallPolicies", "fwp-parent"), "Microsoft.Network/firewallPolicies", """{"threatIntelMode":"Deny"}"""));
            Get($"{RgB("firewallPolicies", "fwp-parent")}/ruleCollectionGroups?api-version={N}", 200, """{"value":[]}""");
            Get($"{RgB("ipGroups", "ipg-dc")}?api-version={N}", 200, Resource(RgB("ipGroups", "ipg-dc"), "Microsoft.Network/ipGroups", """{"ipAddresses":["192.168.10.0/24"]}"""));
            Get($"{RgB("localNetworkGateways", "lng-dc")}?api-version={N}", 403, """{"error":{"code":"AuthorizationFailed","message":"No read access to lng-dc."}}""");
            Get($"{SqlA}/firewallRules?api-version={ApiVersions.Sql}", 200,
                """{"value":[{"name":"AllowAllWindowsAzureIps","properties":{"startIpAddress":"0.0.0.0","endIpAddress":"0.0.0.0"}},{"name":"office","properties":{"startIpAddress":"203.0.113.0","endIpAddress":"203.0.113.255"}}]}""");
            Get($"{WebA}/config/web?api-version={ApiVersions.Web}", 200, """{"properties":{"ipSecurityRestrictions":[{"ipAddress":"Any","action":"Allow","name":"Allow all"}]}}""");
            const string C = ApiVersions.Cdn;
            Get($"{WebB}/config/web?api-version={ApiVersions.Web}", 200, """{"properties":{"ipSecurityRestrictions":[{"ipAddress":"Any","action":"Allow","name":"Allow all"}]}}""");
            Get($"{WebA}/slots/staging/config/web?api-version={ApiVersions.Web}", 200, """{"properties":{"ipSecurityRestrictions":[{"ipAddress":"Any","action":"Allow","name":"Allow all"}]}}""");
            Get($"{AfdA}/afdEndpoints?api-version={C}", 200, $$$$"""{"value":[{"id":"{{{{AfdA}}}}/afdEndpoints/ep-a","name":"ep-a","properties":{"hostName":"afd-a.z01.azurefd.net"}}]}""");
            // The WAF covers the custom domain only; the route also answers on the endpoint's own domain, which has none.
            var policies = $$$$"""{"value":[{"name":"sp","properties":{"parameters":{"type":"WebApplicationFirewall","wafPolicy":{"id":"{{{{WafA}}}}"},"associations":[{"domains":[{"id":"{{{{AfdA}}}}/customDomains/www"}],"patternsToMatch":["/*"]}]}}}]}""";
            Get($"{AfdA}/securityPolicies?api-version={C}", 200, policies);
            Get($"{AfdA}/securityPolicies?api-version={ApiVersions.CdnRoutes}", 200, policies);
            Get($"{AfdA}/customDomains?api-version={ApiVersions.CdnRoutes}", 200, $$$$"""{"value":[{"id":"{{{{AfdA}}}}/customDomains/www","name":"www","properties":{"hostName":"www.contoso.example"}}]}""");
            Get($"{AfdA}/afdEndpoints/ep-a/routes?api-version={ApiVersions.CdnRoutes}", 200,
                $$$$"""{"value":[{"id":"{{{{AfdA}}}}/afdEndpoints/ep-a/routes/web","name":"web","properties":{"linkToDefaultDomain":"Enabled","enabledState":"Enabled","customDomains":[{"id":"{{{{AfdA}}}}/customDomains/www"}],"originGroup":{"id":"{{{{AfdA}}}}/originGroups/og1"}}}]}""");
            Get($"{AfdA}/originGroups?api-version={C}", 200, $$$$"""{"value":[{"id":"{{{{AfdA}}}}/originGroups/og1","name":"og1"}]}""");
            Get($"{AfdA}/originGroups/og1/origins?api-version={C}", 200, """{"value":[{"properties":{"hostName":"app-a.azurewebsites.net"}}]}""");
            Get($"{RgA("virtualHubs", "rs-hub")}/bgpConnections?api-version={N}", 200,
                $$$$"""{"value":[{"id":"{{{{RgA("virtualHubs", "rs-hub")}}}}/bgpConnections/nva1","name":"nva1","properties":{"peerIp":"10.0.5.4","peerAsn":65001}}]}""");
            Post($"{RgA("virtualHubs", "rs-hub")}/bgpConnections/nva1/learnedRoutes?api-version={N}", 200,
                """{"RouteServiceRole_IN_0":[{"localAddress":"10.0.4.4","network":"172.16.0.0/16","nextHop":"10.0.5.4","sourcePeer":"10.0.5.4","origin":"EBgp","asPath":"65001","weight":32768}],"RouteServiceRole_IN_1":[{"localAddress":"10.0.4.5","network":"172.16.0.0/16","nextHop":"10.0.5.4","sourcePeer":"10.0.5.4","origin":"EBgp","asPath":"65001","weight":32768}]}""");
            const string D = ApiVersions.Dns;
            Get($"{RgA("dnsResolvers", "dnspr")}/inboundEndpoints?api-version={D}", 200,
                $$$$"""{"value":[{"name":"in","properties":{"ipConfigurations":[{"privateIpAddress":"10.0.3.4","subnet":{{{{Ref(RgA("virtualNetworks", "vnet-hub") + "/subnets/snet-dns-in")}}}}}]}}]}""");
            Get($"{RgA("dnsForwardingRulesets", "dnsfrs")}/forwardingRules?api-version={D}", 200,
                """{"value":[{"name":"corp","properties":{"domainName":"corp.contoso.local.","forwardingRuleState":"Enabled","targetDnsServers":[{"ipAddress":"192.168.10.5","port":53}]}},{"name":"ext","properties":{"domainName":"partner.example.","forwardingRuleState":"Enabled","targetDnsServers":[{"ipAddress":"51.140.200.53","port":53}]}}]}""");
            Get($"{RgA("dnsForwardingRulesets", "dnsfrs")}/virtualNetworkLinks?api-version={D}", 200,
                $$$$"""{"value":[{"name":"spoke","properties":{"virtualNetwork":{{{{Ref(RgA("virtualNetworks", "vnet-spoke"))}}}}}}]}""");
            // Effective state: routes allowed, NSG rules refused, learned routes from the gateway.
            Post($"{RgA("networkInterfaces", "NIC-web-1")}/effectiveRouteTable?api-version={N}", 200,
                """{"value":[{"source":"User","state":"Active","addressPrefix":["0.0.0.0/0"],"nextHopType":"VirtualAppliance","nextHopIpAddress":["10.0.1.4"]},{"source":"Default","state":"Active","addressPrefix":["10.1.0.0/16"],"nextHopType":"VnetLocal","nextHopIpAddress":[]}]}""");
            Post($"{RgA("networkInterfaces", "NIC-web-1")}/effectiveNetworkSecurityGroups?api-version={N}", 403, """{"error":{"code":"AuthorizationFailed","message":"Not allowed."}}""");
            // Network Manager admin rules: one Always Allow rule on the hub, none on the spoke.
            Post($"{RgA("virtualNetworks", "vnet-hub")}/listNetworkManagerEffectiveSecurityAdminRules?api-version={N}", 200,
                """{"value":[{"id":"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/networkManagers/nm/securityAdminConfigurations/cfg/ruleCollections/rc/rules/always-https","kind":"Custom","properties":{"protocol":"Tcp","sources":[{"addressPrefix":"Internet","addressPrefixType":"ServiceTag"}],"destinations":[],"sourcePortRanges":[],"destinationPortRanges":["443"],"access":"AlwaysAllow","priority":10,"direction":"Inbound"}}]}""");
            Post($"{RgA("virtualNetworks", "vnet-spoke")}/listNetworkManagerEffectiveSecurityAdminRules?api-version={N}", 200, """{"value":[]}""");
            // Azure Policy in subscription A: Deny-Subnet-Without-Nsg enforced from an ALZ assignment, a built-in audit.
            Post(Uri.UnescapeDataString(DiscoveryService.PolicySummaryPath(SubA)), 200,
                """{"value":[{"policyAssignments":[{"policyAssignmentId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyAssignments/Enforce-Net","policyDefinitions":[{"policyDefinitionId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyDefinitions/Deny-Subnet-Without-Nsg","policyDefinitionReferenceId":"Deny-Subnet-Without-Nsg","effect":"deny","results":{"nonCompliantResources":1}}]},{"policyAssignmentId":"/subscriptions/11111111-1111-4111-8111-111111111111/providers/Microsoft.Authorization/policyAssignments/asb","policyDefinitions":[{"policyDefinitionId":"/providers/Microsoft.Authorization/policyDefinitions/83a86a26-fd1f-447c-b59d-e51f44264114","policyDefinitionReferenceId":"","effect":"audit","results":{"nonCompliantResources":0}}]}]}]}""");
            Get(Uri.UnescapeDataString(DiscoveryService.PolicyAssignmentsPath(SubA)), 200,
                """{"value":[{"id":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyAssignments/Enforce-Net","properties":{"displayName":"Enforce network guardrails","enforcementMode":"Default","policyDefinitionId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policySetDefinitions/Enforce-Guardrails-Network"}},{"id":"/subscriptions/11111111-1111-4111-8111-111111111111/providers/Microsoft.Authorization/policyAssignments/asb","properties":{"displayName":"Security benchmark","enforcementMode":"Default","policyDefinitionId":"/providers/Microsoft.Authorization/policyDefinitions/83a86a26-fd1f-447c-b59d-e51f44264114"}},{"id":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyAssignments/Enforce-Old-Net","properties":{"displayName":"Old network rules","enforcementMode":"Default","notScopes":["/providers/Microsoft.Management/managementGroups/alz-corp"],"policyDefinitionId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyDefinitions/Deny-Subnet-Without-Nsg"}}]}""");
            Get(DiscoveryService.PolicySetPath("/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policySetDefinitions/Enforce-Guardrails-Network"), 200,
                """{"properties":{"policyDefinitions":[{"policyDefinitionId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyDefinitions/Deny-Subnet-Without-Nsg","policyDefinitionReferenceId":"Deny-Subnet-Without-Nsg"},{"policyDefinitionId":"/providers/Microsoft.Management/managementGroups/alz/providers/Microsoft.Authorization/policyDefinitions/Deny-MgmtPorts-From-Internet","policyDefinitionReferenceId":"Deny-MgmtPorts-From-Internet"}]}}""");
            // Defender for Cloud in subscription A: one open recommendation on the web NIC's VM, one healthy.
            Get(Uri.UnescapeDataString(DiscoveryService.DefenderAssessmentsPath(SubA)), 200,
                $$$$"""{"value":[{"name":"a1","properties":{"displayName":"Management ports should be closed on your virtual machines","status":{"code":"Unhealthy"},"resourceDetails":{"Source":"Azure","Id":"/subscriptions/{{{{SubA}}}}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-web-1"},"metadata":{"severity":"High"}}},{"name":"a2","properties":{"displayName":"Healthy thing","status":{"code":"Healthy"},"resourceDetails":{"Source":"Azure","Id":"/subscriptions/{{{{SubA}}}}/x"},"metadata":{"severity":"Low"}}}]}""");
            Post($"{RgA("virtualNetworkGateways", "vpngw")}/getLearnedRoutes?api-version={N}", 200,
                """{"value":[{"network":"192.168.0.0/16","nextHop":"10.0.2.4","origin":"EBgp","sourcePeer":"10.0.2.4","asPath":"65010"}]}""");
        }

        public void SetAnswer(string method, string pathAndQuery, int status, string body) => _answers[$"{method} {pathAndQuery}"] = (status, body);

        public (int, string) Answer(string method, string pathAndQuery) =>
            _answers.TryGetValue($"{method} {Uri.UnescapeDataString(pathAndQuery)}", out var a) ? a
                : (404, $$$$"""{"error":{"code":"ResourceNotFound","message":"{{{{method}}}} {{{{pathAndQuery}}}} isn't in the test estate."}}""");

        /// <summary>When set, Resource Graph refuses the Defender for Cloud query (the scan falls back to per-subscription lists).</summary>
        public bool RefuseDefenderGraph { get; set; }

        public (int, string) Graph(string body) => Graph(body, out _);

        public (int, string) Graph(string body, out string? kind)
        {
            using var req = JsonDocument.Parse(body);
            var subs = req.RootElement.GetProperty("subscriptions").EnumerateArray().Select(s => s.GetString()!).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var skip = req.RootElement.GetProperty("options").TryGetProperty("$skipToken", out var st) ? st.GetString() : null;
            kind = ReplayHandler.GraphQueryKind(req.RootElement.GetProperty("query").GetString());
            if (kind == "defender" && RefuseDefenderGraph) return (403, """{"error":{"code":"AuthorizationFailed","message":"No."}}""");
            var rows = (kind == "defender" ? _defenderRows : _rows).Where(r => subs.Contains(JsonDocument.Parse(r).RootElement.GetProperty("subscriptionId").GetString()!)).ToList();
            var page = skip is null ? rows.Take(5) : rows.Skip(5);
            var next = skip is null && rows.Count > 5 ? ",\"$skipToken\":\"p2\"" : "";
            return (200, $"{{\"totalRecords\":{rows.Count},\"count\":{page.Count()},\"data\":[{string.Join(",", page)}]{next}}}");
        }

        /// <summary>The estate for the fake az: answers by "METHOD path", and the Resource Graph rows.</summary>
        public string FixtureJson()
        {
            var answers = new JsonObject();
            foreach (var (k, (status, body)) in _answers) answers[k] = new JsonObject { ["status"] = status, ["body"] = body };
            return new JsonObject
            {
                ["account"] = new JsonObject { ["tenantId"] = Tenant, ["user"] = new JsonObject { ["name"] = "user@contoso.example" } },
                ["answers"] = answers,
                ["rows"] = new JsonArray(_rows.Select(r => JsonNode.Parse(r)).ToArray()),
                ["defenderRows"] = new JsonArray(_defenderRows.Select(r => JsonNode.Parse(r)).ToArray()),
            }.ToJsonString();
        }
    }

    /// <summary>
    /// A stand-in for the az CLI, as a PowerShell 7 script: prints what the estate holds for each read, writes
    /// failures to stderr the way az does and exits 1, and logs every command line.
    /// </summary>
    private static readonly string FakeAz = """
        #!/usr/bin/env pwsh
        $ErrorActionPreference = 'Stop'
        Add-Content -LiteralPath '__LOG__' -Value ($args -join ' ')
        $estate = Get-Content -Raw -LiteralPath '__FIXTURE__' | ConvertFrom-Json -Depth 100 -AsHashtable
        function Reply($a) {
            if ($a.status -eq 200) { [Console]::Out.WriteLine($a.body); exit 0 }
            $word = @{ 403 = 'Forbidden'; 404 = 'Not Found'; 400 = 'Bad Request' }[[int]$a.status]
            [Console]::Error.WriteLine("ERROR: $word($($a.body))"); exit 1
        }
        function Answer($key) {
            if ($estate.answers.ContainsKey($key)) { Reply $estate.answers[$key] }
            Reply @{ status = 404; body = '{"error":{"code":"ResourceNotFound","message":"not in the fake estate"}}' }
        }
        $line = $args -join ' '
        if ($line -like 'account show*') { $estate.account | ConvertTo-Json -Depth 5; exit 0 }
        if ($line -like 'version*') { '{"azure-cli":"2.67.0"}'; exit 0 }
        if ($args[0] -eq 'rest') {
            $method = $args[2]; $url = $args[4]
            $path = [Uri]::UnescapeDataString(([Uri]$url).PathAndQuery)
            if ($method -eq 'post' -and $path -like '*/listNetworkManagerEffectiveSecurityAdminRules*') { Answer "POST $path" }
            if ($method -eq 'post' -and $path -like '*/policyStates/latest/summarize*') { Answer "POST $path" }
            if ($method -eq 'post') {
                $body = Get-Content -Raw -LiteralPath ($args[6].Substring(1)) | ConvertFrom-Json -AsHashtable
                $subs = @($body.subscriptions)
                Add-Content -LiteralPath '__LOG__' -Value ('#graph ' + ($subs -join ','))
                $all = if ($body.query -like 'securityresources*') { $estate.defenderRows } else { $estate.rows }
                $rows = @($all | Where-Object { $subs -contains $_.subscriptionId })
                $skip = $body.options['$skipToken']
                $page = if ($skip) { @($rows | Select-Object -Skip 5) } else { @($rows | Select-Object -First 5) }
                $out = [ordered]@{ totalRecords = $rows.Count; count = @($page).Count; data = @($page) }   # an if unrolls a one-row array
                if (-not $skip -and $rows.Count -gt 5) { $out['$skipToken'] = 'p2' }
                $out | ConvertTo-Json -Depth 100; exit 0
            }
            Answer "GET $path"
        }
        if ($args[0] -eq 'network' -and $args[1] -eq 'routeserver') { Answer ("POST $($args[5])/learnedRoutes" + '?api-version=__NETWORK__') }
        if ($args[0] -eq 'network') {
            $id = $args[4]
            $action = @{ 'show-effective-route-table' = 'effectiveRouteTable'; 'list-effective-nsg' = 'effectiveNetworkSecurityGroups'; 'list-learned-routes' = 'getLearnedRoutes' }[$args[2]]
            $key = "POST $id/$action" + '?api-version=__NETWORK__'
            # The real az prints a bare list for some of these; the script wraps it.
            if ($action -eq 'getLearnedRoutes' -and $estate.answers.ContainsKey($key) -and $estate.answers[$key].status -eq 200) {
                ($estate.answers[$key].body | ConvertFrom-Json -AsHashtable).value | ConvertTo-Json -Depth 20 -AsArray; exit 0
            }
            Answer $key
        }
        [Console]::Error.WriteLine("ERROR: fake az doesn't know: $line"); exit 2
        """.Replace("__NETWORK__", ApiVersions.Network);
}
