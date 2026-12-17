using System.IO.Compression;
using AzScope.Core.Analysis;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>F9 Design-review pack and its redaction. Local files only.</summary>
public class ReviewPackTests
{
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    // Identifiers from the sample estate that must not survive redaction.
    private static readonly string[] Secrets =
    [
        "vnet-app-prod", "vnet-hub-uks", "afw-hub-uks", "snet-web", "rg-app-prod", "vm-jump-01", "pip-vm-jump-01", "lng-london-dc",
        "sub-app-prod", "sub-connectivity-prod", "fwp-prod", "20.68.14.7", "20.50.1.10", "10.10.1.10", "10.10.1.4", "203.0.113.10",
        SampleEstate.SubApp, SampleEstate.Tenant, "sample@contoso.example", "contoso",
    ];

    private static async Task<Dictionary<string, string>> Pack(Snapshot snap, bool redact)
    {
        var zip = Path.Combine(Path.GetTempPath(), $"azscope-test-{Guid.NewGuid():N}.zip");
        try
        {
            await ReviewPack.WriteAsync(snap, zip, new ReviewPackOptions { Redact = redact, RedactionKey = Key });
            using var archive = ZipFile.OpenRead(zip);
            var files = new Dictionary<string, string>();
            foreach (var e in archive.Entries.Where(e => e.Length > 0))
            {
                var name = e.FullName.Replace('\\', '/');
                if (name.EndsWith(".vsdx"))
                {
                    // A .vsdx is a zip of XML parts: read each part so the leak check sees the Visio text too.
                    using var ms = new MemoryStream();
                    using (var es = e.Open()) es.CopyTo(ms);
                    using var vsdx = new ZipArchive(ms, ZipArchiveMode.Read);
                    files[name] = string.Join("\n", vsdx.Entries.Where(x => x.Length > 0).Select(x => new StreamReader(x.Open()).ReadToEnd()));
                }
                else files[name] = new StreamReader(e.Open()).ReadToEnd();
            }
            return files;
        }
        finally { File.Delete(zip); }
    }

    [Fact]
    public async Task The_pack_holds_every_diagram_every_csv_and_a_summary_but_not_the_snapshot()
    {
        var files = await Pack(SampleEstate.Create(), redact: false);
        Assert.Contains("diagram.html", files.Keys);
        Assert.Contains("diagram.vsdx", files.Keys);
        Assert.Contains("diagram.drawio", files.Keys);
        Assert.Contains("diagram.svg", files.Keys);
        Assert.Contains("summary.md", files.Keys);
        foreach (var csv in new[] { "egress", "routes", "firewall-rules", "findings", "internet-exposure", "guardrails", "orphans", "ip-usage" })
            Assert.Contains($"csv/{csv}.csv", files.Keys);
        Assert.DoesNotContain(files.Keys, k => k.EndsWith(".json"));
        Assert.Contains("vnet-app-prod", files["csv/egress.csv"]);
        Assert.Contains("Nothing was sent to or changed in Azure", files["summary.md"]);
    }

    [Fact]
    public async Task A_redacted_pack_leaks_no_names_ids_or_addresses()
    {
        var files = await Pack(SampleEstate.Create(), redact: true);
        foreach (var (name, content) in files)
            foreach (var secret in Secrets)
                Assert.False(content.Contains(secret, StringComparison.OrdinalIgnoreCase), $"{name} still contains {secret}");
        Assert.Contains(SnapshotMeta.RedactedLabel, files["summary.md"]);
        Assert.Contains("Kept as they are", files["summary.md"]);
        Assert.Contains("ExpressRoute provider and peering location", files["summary.md"]);
        foreach (var stamped in new[] { "diagram.html", "diagram.svg", "diagram.drawio", "diagram.vsdx" })
            Assert.True(files[stamped].Contains("Redacted copy"), $"{stamped} isn't stamped as a redacted copy");
    }

    // Synthetic identifiers planted where the redactor used to pass text through: quoted Azure errors, sign-in errors,
    // the collection script's warnings, request paths and a custom zone that only looks like a privatelink one.
    private const string CanarySub = "5ca1ab1e-0000-4000-8000-00000000c0de";
    private const string CanaryTenant = "7e57ab1e-1111-4111-8111-00000000c0de";
    private const string CanaryObject = "0b1ec7ed-2222-4222-8222-00000000c0de";
    private static readonly string[] Canaries =
    [
        CanarySub, CanaryTenant, CanaryObject, "zzcanary", "alice.admin@", "198.51.100.77",
    ];

    private static string Around(string content, string secret)
    {
        var i = content.IndexOf(secret, StringComparison.OrdinalIgnoreCase);
        return content[Math.Max(0, i - 80)..Math.Min(content.Length, i + secret.Length + 40)];
    }

    private static Snapshot WithCanaries()
    {
        var snap = SampleEstate.Create();
        var scope = $"/subscriptions/{CanarySub}/resourceGroups/rg-zzcanary-secret/providers/Microsoft.Network/networkInterfaces/nic-zzcanary";
        var azure = $"403 AuthorizationFailed: The client 'alice.admin@zzcanarycorp.example' with object id '{CanaryObject}' does not have authorization to perform action " +
                    $"'Microsoft.Network/networkInterfaces/effectiveRouteTable/action' over scope '{scope}' or the scope is invalid. Tenant {CanaryTenant} (zzcanarycorp.onmicrosoft.com), caller 198.51.100.77.";
        snap.Meta.Warnings.AddRange(
        [
            $"Effective routes for vm-jump-01-nic: {azure}",
            $"Firewall policy fwp-prod: {azure}",
            $"Route Server vnet-hub-uks: 500 : zzcanary internal error for {CanaryTenant}",
            $"Out-of-scope reference vnet-zzcanary in subscription {CanarySub}, referenced by vnet-app-prod, couldn't be read: Timed out waiting for {scope}/effectiveRouteTable?api-version=2024-05-01. It is shown as not readable and the scan carried on without it.",
            $"Out-of-scope reference vnet-zzcanary in subscription {CanarySub} couldn't be read: you don't have read access to it (it needs Microsoft.Network/virtualNetworks/read, for example the Reader role on it or its subscription). It is shown as not readable and the scan carried on without it.",
            $"Sign-in skipped Azure CLI: AADSTS50076 for alice.admin@zzcanarycorp.example in tenant {CanaryTenant} (zzcanarycorp.onmicrosoft.com)",
            $"Sign-in skipped zzcanary-broker: token for {CanaryObject} expired",
            $"Offline collection incomplete: Page 2 of {scope} couldn't be read (status 403), so that list is incomplete: client alice.admin@zzcanarycorp.example",
            $"3 reads were not in the collection and show as not readable, for example GET {scope}/effectiveRouteTable. A script from this version of AzScope collects them.",
            $"Effective state was denied in subscription zzcanary-sub ({CanarySub}): routes there are computed, not verified.",
        ]);
        var rg = $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg-app-prod/providers/Microsoft.Network";
        snap.Inventory.PrivateDnsZones.Add(new() { Id = $"{rg}/privateDnsZones/privatelink.zzcanarycorp.example", Name = "privatelink.zzcanarycorp.example" });
        snap.Inventory.PrivateDnsZones.Add(new() { Id = $"{rg}/privateDnsZones/privatelink.zzcanary.blob.core.windows.net", Name = "privatelink.zzcanary.blob.core.windows.net" });
        snap.Inventory.PrivateDnsZones.Add(new() { Id = $"{rg}/privateDnsZones/privatelink.vaultcore.azure.net", Name = "privatelink.vaultcore.azure.net" });
        Analyzer.Analyze(snap);
        return snap;
    }

    [Fact]
    public async Task No_file_of_a_redacted_pack_holds_what_a_warning_quoted_or_a_custom_zone_name()
    {
        var snap = WithCanaries();
        // The planted identifiers do reach an unredacted pack, so the check below is looking in the right places.
        var plain = string.Join("\n", (await Pack(snap, redact: false)).Values);
        foreach (var canary in Canaries) Assert.Contains(canary, plain, StringComparison.OrdinalIgnoreCase);

        var files = await Pack(snap, redact: true);
        Assert.True(files.Count >= 13, "the pack is missing files");
        foreach (var (name, content) in files)
            foreach (var secret in Canaries.Concat(Secrets))
                Assert.False(content.Contains(secret, StringComparison.OrdinalIgnoreCase), $"{name} still contains {secret}: …{Around(content, secret)}…");

        // What AzScope itself wrote is still there, so the reader knows the scan was incomplete and why.
        var html = files["diagram.html"];
        Assert.Contains("Effective routes for ", html);
        Assert.Contains("Azure answered 403 AuthorizationFailed", html);
        Assert.Contains("Azure answered 500", html);
        Assert.Contains("Sign-in skipped Azure CLI", html);
        Assert.Contains("Sign-in skipped a cached sign-in", html);
        Assert.Contains("the collection script gave 1 warning", html);
        Assert.Contains("3 reads were not in the collection and show as not readable. A script from", html);
        Assert.Contains("you don&apos;t have read access to it", html.Replace("&#39;", "&apos;"));
        Assert.Contains("Scan warnings keep their wording", files["summary.md"]);
    }

    [Fact]
    public void A_redacted_warning_keeps_its_wording_and_drops_what_it_quoted()
    {
        var red = new SnapshotRedactor(Key).Redact(WithCanaries());
        var w = red.Meta.Warnings;
        Assert.Contains(w, x => x.StartsWith("Effective routes for ") && x.EndsWith($": Azure answered 403 AuthorizationFailed {SnapshotRedactor.QuoteRemoved}."));
        Assert.Contains(w, x => x.StartsWith("Route Server ") && x.EndsWith($": Azure answered 500 {SnapshotRedactor.QuoteRemoved}."));
        Assert.Contains(w, x => x.StartsWith("Out-of-scope reference name-") && x.EndsWith($"couldn't be read: {SnapshotRedactor.QuoteRemoved}."));
        Assert.Contains(w, x => x.StartsWith("Out-of-scope reference name-") && x.Contains("couldn't be read: you don't have read access to it (it needs Microsoft.Network/virtualNetworks/read"));
        Assert.Contains($"Sign-in skipped Azure CLI {SnapshotRedactor.QuoteRemoved}.", w);
        Assert.Contains("3 reads were not in the collection and show as not readable. A script from this version of AzScope collects them.", w);
        Assert.Contains(w, x => x.StartsWith("Effective state was denied in subscription subscription-") && x.EndsWith(": routes there are computed, not verified."));
        Assert.DoesNotContain(w, x => x.StartsWith("Offline collection incomplete"));
        // The sample estate's own warnings (AzScope's wording, no quotes) come through.
        Assert.Equal(SampleEstate.Create().Meta.Warnings.Count + 1, new SnapshotRedactor(Key).Redact(SampleEstate.Create()).Meta.Warnings.Count);
    }

    // The access templates that quote an Azure error in brackets. Access data never goes into a redacted copy, but if a
    // warning like these ever reaches the snapshot's own warnings, the quote must still go.
    [Theory]
    [InlineData("Deny assignments in sub-app-prod couldn't be read ({0}), so access shown there may be overstated.", "Deny assignments in subscription-", "couldn't be read (Azure answered 403 AuthorizationFailed, the message is left out of a redacted copy), so access shown there may be overstated.")]
    [InlineData("Resources in sub-app-prod couldn't be listed ({0}). Access is shown only for the scopes that have assignments there.", "Resources in subscription-", "couldn't be listed (Azure answered 403 AuthorizationFailed, the message is left out of a redacted copy). Access is shown only for the scopes that have assignments there.")]
    public void An_Azure_error_quoted_in_brackets_is_left_out(string template, string starts, string ends)
    {
        var azure = $"403 AuthorizationFailed: The client 'alice.admin@zzcanarycorp.example' with object id '{CanaryObject}' does not have authorization (action 'Microsoft.Authorization/denyAssignments/read') over scope '/subscriptions/{CanarySub}' or the scope is invalid.";
        var r = new SnapshotRedactor(Key);
        r.Redact(WithCanaries());   // learns the estate's names, as a real redaction does first
        var w = Assert.Single(r.SanitizeWarnings([string.Format(template, azure)]));
        foreach (var secret in Canaries.Concat(Secrets).Append("does not have authorization")) Assert.DoesNotContain(secret, w, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(starts, w);
        Assert.EndsWith(ends, w);
    }

    [Fact]
    public void Two_callers_in_one_pack_stay_two_people()
    {
        var snap = SampleEstate.Create();
        snap.Meta.Warnings.Add("Firewall policy fwp-prod couldn't be read for bob@zzcanarycorp.example, then for alice@zzcanarycorp.example, then for bob@zzcanarycorp.example again.");
        var w = string.Join("\n", new SnapshotRedactor(Key).Redact(snap).Meta.Warnings);
        Assert.DoesNotContain("zzcanarycorp", w);
        var m = System.Text.RegularExpressions.Regex.Match(w, @"for (user\d+@example\.com), then for (user\d+@example\.com), then for (user\d+@example\.com) again");
        Assert.True(m.Success, w);
        Assert.NotEqual(m.Groups[1].Value, m.Groups[2].Value);   // bob and alice stay two people
        Assert.Equal(m.Groups[1].Value, m.Groups[3].Value);      // and bob is the same person both times
    }

    [Theory]
    [InlineData("privatelink.1.azurestaticapps.net", true)]
    [InlineData("privatelink.blob.core.windows.net", true)]
    [InlineData("privatelink.vaultcore.azure.net", true)]
    [InlineData("privatelink.database.usgovcloudapi.net", true)]
    [InlineData("privatelink.westeurope.azmk8s.io", true)]
    [InlineData("privatelink.we.backup.windowsazure.com", true)]
    [InlineData("privatelink.contoso.example", false)]
    [InlineData("privatelink.contoso.blob.core.windows.net", false)]
    [InlineData("privatelink.contoso-prod.azmk8s.io", false)]
    [InlineData("privatelink.a1b2c3d4e5f6.database.windows.net", false)]   // a SQL managed instance's own DNS prefix
    [InlineData("contoso.internal", false)]
    public void Only_the_privatelink_zones_Azure_defines_keep_their_name(string zone, bool kept)
    {
        Assert.Equal(kept, SnapshotRedactor.IsAzurePrivateLinkZone(zone));
        var snap = SampleEstate.Create();
        var id = $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg-app-prod/providers/Microsoft.Network/privateDnsZones/{zone}";
        snap.Inventory.PrivateDnsZones.Add(new() { Id = id, Name = zone });
        var red = new SnapshotRedactor(Key).Redact(snap);
        Assert.Equal(kept, red.Inventory.PrivateDnsZones.Any(z => z.Name == zone));
    }

    [Fact]
    public void Management_group_names_are_redacted_alike_in_ids_and_in_a_subscriptions_ancestry()
    {
        var original = SampleEstate.Create();
        var sub = original.Inventory.Subscriptions.First();
        sub.ManagementGroups = ["contoso-corp", "contoso-platform", SampleEstate.Tenant];
        original.Inventory.PolicyRules.Add(new PolicyRuleState
        {
            SubscriptionId = sub.Id, AssignmentId = "/providers/Microsoft.Management/managementGroups/contoso-corp/providers/Microsoft.Authorization/policyAssignments/deny-pip",
            AssignmentName = "Deny public IPs", DefinitionId = "/providers/Microsoft.Authorization/policyDefinitions/x", Effect = "deny",
        });
        var redacted = new SnapshotRedactor(Key).Redact(original);
        var json = redacted.ToJson();
        Assert.DoesNotContain("contoso", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(SampleEstate.Tenant, json, StringComparison.OrdinalIgnoreCase);
        var chain = redacted.Inventory.Subscriptions.Single(s => s.ManagementGroups is not null).ManagementGroups!;
        var rule = redacted.Inventory.PolicyRules.Single(r => r.AssignmentId.Contains("/managementGroups/"));
        Assert.Equal($"/providers/Microsoft.Management/managementGroups/{chain[0]}/providers/Microsoft.Authorization/policyAssignments/{ResourceIds.NameOf(rule.AssignmentId)}", rule.AssignmentId);
        Assert.Equal(redacted.Inventory.Subscriptions.Single(s => s.ManagementGroups is not null).TenantId, chain[2]);   // the root group maps as the tenant id
    }

    [Fact]
    public void Redaction_keeps_the_analysis_the_same()
    {
        var original = SampleEstate.Create();
        var redacted = new SnapshotRedactor(Key).Redact(original);
        Assert.Equal(original.Findings.Select(f => (f.Code, f.Severity)).Order(), redacted.Findings.Select(f => (f.Code, f.Severity)).Order());
        Assert.Equal(original.Paths.Select(p => (p.Internet, p.OnPremises)).Order(), redacted.Paths.Select(p => (p.Internet, p.OnPremises)).Order());
        Assert.Equal(new GuardrailEvaluator(new NetworkIndex(original.Inventory)).Run(original.Paths).Summary,
                     new GuardrailEvaluator(new NetworkIndex(redacted.Inventory)).Run(redacted.Paths).Summary);
        Assert.Equal(new ExposureAnalyzer(new NetworkIndex(original.Inventory)).Run().Select(e => (e.Kind, e.Risk, e.Ports)),
                     new ExposureAnalyzer(new NetworkIndex(redacted.Inventory)).Run().Select(e => (e.Kind, e.Risk, e.Ports)));
        // The original is untouched.
        Assert.Contains(original.Inventory.VirtualNetworks, v => v.Name == "vnet-app-prod");
    }

    [Fact]
    public void Addresses_keep_their_prefix_relationships_and_special_ranges()
    {
        var redacted = new SnapshotRedactor(Key).Redact(SampleEstate.Create(analyze: false));
        foreach (var v in redacted.Inventory.VirtualNetworks)
        {
            var space = IpPrefix.Parse(v.AddressPrefixes[0]);
            Assert.StartsWith("10.", v.AddressPrefixes[0]);   // private stays private
            Assert.All(v.Subnets, s => Assert.True(space.Contains(IpPrefix.Parse(s.Prefix)), $"{s.Prefix} left {space}"));
            Assert.Matches(@"^(vnet-\d\d)$", v.Name);
        }
        var routes = redacted.Inventory.RouteTables.SelectMany(t => t.Routes).ToList();
        Assert.Contains(routes, r => r.AddressPrefix == "0.0.0.0/0");
        // Reserved subnet names are functional and stay.
        Assert.Contains(redacted.Inventory.VirtualNetworks.SelectMany(v => v.Subnets), s => s.Name == "AzureFirewallSubnet");
        Assert.Equal("", redacted.Meta.ScannedBy);
        Assert.True(redacted.Meta.Redacted);
    }

    [Fact]
    public void The_same_key_gives_the_same_pack_and_a_new_key_a_different_one()
    {
        var snap = SampleEstate.Create(analyze: false);
        string Pip(SnapshotRedactor r) => r.Redact(snap).Inventory.PublicIps.Select(p => p.IpAddress).First(ip => ip is not null)!;
        Assert.Equal(Pip(new SnapshotRedactor(Key)), Pip(new SnapshotRedactor(Key)));
        var other = Enumerable.Range(100, 32).Select(i => (byte)i).ToArray();
        Assert.NotEqual(Pip(new SnapshotRedactor(Key)), Pip(new SnapshotRedactor(other)));
    }
}
