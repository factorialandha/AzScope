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
                    files[name] = string.Join("\n", vsdx.Entries.Where(x => x.FullName.EndsWith(".xml")).Select(x => new StreamReader(x.Open()).ReadToEnd()));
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
