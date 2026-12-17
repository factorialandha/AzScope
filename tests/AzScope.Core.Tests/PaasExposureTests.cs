using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class PaasExposureTests
{
    const string Sub = "00000000-0000-0000-0000-0000000000aa";
    static string Id(string provider, string name) => $"/subscriptions/{Sub}/resourceGroups/rg-data/providers/{provider}/{name}";

    static PaasService Map(string type, string provider, string name, string props, string sku = "null")
    {
        using var doc = JsonDocument.Parse($$"""{"id":"{{Id(provider, name)}}","name":"{{name}}","type":"{{type}}","location":"uksouth","sku":{{sku}},"properties":{{props}}}""");
        return Mappers.Paas(doc.RootElement);
    }

    [Fact]
    public void Storage_open_to_all_networks_with_public_blobs_is_high()
    {
        var s = Map("Microsoft.Storage/storageAccounts", "Microsoft.Storage/storageAccounts", "stopen",
            """{"publicNetworkAccess":"Enabled","allowBlobPublicAccess":true,"networkAcls":{"defaultAction":"Allow","ipRules":[]}}""");
        Assert.Equal("microsoft.storage/storageaccounts", s.Type);
        Assert.Equal(PaasAccess.Open, PaasExposure.Evaluate(s));
        var e = Assert.Single(PaasExposure.Entries(new Inventory { PaasServices = [s] }, _ => "sub"));
        Assert.Equal(ExposureKind.PaasPublic, e.Kind);
        Assert.Equal(ExposureRisk.High, e.Risk);
        Assert.True(e.Unfiltered);
        Assert.All(e.Hops, h => Assert.Null(h.ResourceId));   // not on the diagram, so no "Show on diagram"
        Assert.Contains("anonymously", e.Why);
        var f = Assert.Single(PaasExposure.Findings(new Inventory { PaasServices = [s] }));
        Assert.Equal(("PAAS-PUBLIC-OPEN", Severity.High), (f.Code, f.Severity));
    }

    [Fact]
    public void A_service_with_no_network_acl_is_open_and_medium()
    {
        var s = Map("microsoft.keyvault/vaults", "Microsoft.KeyVault/vaults", "kv1", """{"enableRbacAuthorization":true}""");
        Assert.Equal(PaasAccess.Open, PaasExposure.Evaluate(s));
        Assert.Equal(ExposureRisk.Medium, PaasExposure.Entries(new Inventory { PaasServices = [s] }, _ => "").Single().Risk);
    }

    [Fact]
    public void Public_access_off_or_vnet_injected_is_private_and_not_listed()
    {
        var off = Map("microsoft.storage/storageaccounts", "Microsoft.Storage/storageAccounts", "stprivate",
            """{"publicNetworkAccess":"Disabled","networkAcls":{"defaultAction":"Allow"}}""");
        var injected = Map("microsoft.dbforpostgresql/flexibleservers", "Microsoft.DBforPostgreSQL/flexibleServers", "pg1",
            $$$"""{"network":{"publicNetworkAccess":"Enabled","delegatedSubnetResourceId":"{{{Id("Microsoft.Network/virtualNetworks", "v/subnets/pg")}}}"}}""");
        Assert.Equal(PaasAccess.Private, PaasExposure.Evaluate(off));
        Assert.Equal(PaasAccess.Private, PaasExposure.Evaluate(injected));
        Assert.False(DiscoveryService.NeedsRuleRead(injected));
        Assert.False(DiscoveryService.NeedsRuleRead(new PaasService { Type = "microsoft.sql/servers", PublicNetworkAccess = "SecuredByPerimeter" }));
        Assert.Empty(PaasExposure.Entries(new Inventory { PaasServices = [off, injected] }, _ => ""));
        Assert.Empty(PaasExposure.Findings(new Inventory { PaasServices = [off, injected] }));
    }

    [Fact]
    public void Deny_with_ip_rules_is_restricted_and_only_vnet_rules_is_not_exposed()
    {
        var ips = Map("microsoft.storage/storageaccounts", "Microsoft.Storage/storageAccounts", "st2",
            """{"networkAcls":{"defaultAction":"Deny","ipRules":[{"value":"198.51.100.0/24","action":"Allow"}],"virtualNetworkRules":[{"id":"x"}]}}""");
        var vnetOnly = Map("microsoft.storage/storageaccounts", "Microsoft.Storage/storageAccounts", "st3",
            """{"networkAcls":{"defaultAction":"Deny","ipRules":[],"virtualNetworkRules":[{"id":"x"}]}}""");
        Assert.Equal(PaasAccess.Restricted, PaasExposure.Evaluate(ips));
        Assert.Equal(PaasAccess.ServiceOnly, PaasExposure.Evaluate(vnetOnly));
        var e = Assert.Single(PaasExposure.Entries(new Inventory { PaasServices = [ips, vnetOnly] }, _ => ""));
        Assert.Equal(ExposureRisk.Low, e.Risk);
        Assert.False(e.Unfiltered);
        Assert.Equal("198.51.100.0/24", e.PublicIp);
        Assert.Empty(PaasExposure.Findings(new Inventory { PaasServices = [ips, vnetOnly] }));   // not exposed broadly: no finding
    }

    [Fact]
    public void A_broad_rule_makes_a_restricted_endpoint_medium()
    {
        Assert.True(PaasExposure.IsBroad("20.0.0.0/8"));
        Assert.True(PaasExposure.IsBroad("1.0.0.0-1.255.255.255"));
        Assert.False(PaasExposure.IsBroad("203.0.113.0/24"));
        Assert.False(PaasExposure.IsBroad("203.0.113.0-203.0.113.255"));
        var s = new PaasService { Id = Id("Microsoft.Storage/storageAccounts", "st"), Name = "st", Type = "microsoft.storage/storageaccounts", DefaultAction = "Deny", IpRules = ["20.0.0.0/8"] };
        Assert.Equal(ExposureRisk.Medium, PaasExposure.Entries(new Inventory { PaasServices = [s] }, _ => "").Single().Risk);
    }

    [Fact]
    public void Sql_rules_are_read_separately_and_classified()
    {
        var sql = Map("microsoft.sql/servers", "Microsoft.Sql/servers", "sql1", """{"publicNetworkAccess":"Enabled"}""");
        Assert.True(DiscoveryService.NeedsRuleRead(sql));
        Assert.Equal($"{sql.Id}/firewallRules?api-version={ApiVersions.Sql}", DiscoveryService.PaasRulesPath(sql));
        Assert.Equal(PaasAccess.NotChecked, PaasExposure.Evaluate(sql));   // rules not read yet
        Assert.Equal(Evidence.Inferred, PaasExposure.Entries(new Inventory { PaasServices = [sql] }, _ => "").Single().Evidence);

        static IEnumerable<JsonElement> Rules(string json) => JsonDocument.Parse(json).RootElement.EnumerateArray().Select(e => e.Clone()).ToList();
        Mappers.ApplySqlFirewallRules(sql, Rules("""[{"properties":{"startIpAddress":"0.0.0.0","endIpAddress":"0.0.0.0"}}]"""));
        Assert.Equal(PaasAccess.AzureServices, PaasExposure.Evaluate(sql));
        Assert.Equal("PAAS-AZURE-SERVICES", PaasExposure.Findings(new Inventory { PaasServices = [sql] }).Single().Code);

        Mappers.ApplySqlFirewallRules(sql, Rules("""[{"properties":{"startIpAddress":"0.0.0.0","endIpAddress":"255.255.255.255"}}]"""));
        Assert.Equal(PaasAccess.Open, PaasExposure.Evaluate(sql));
        Assert.Equal(Severity.High, PaasExposure.Findings(new Inventory { PaasServices = [sql] }).Single().Severity);

        Mappers.ApplySqlFirewallRules(sql, Rules("[]"));
        Assert.Equal(PaasAccess.ServiceOnly, PaasExposure.Evaluate(sql));   // no rules: nothing public gets in
    }

    [Fact]
    public void Namespace_rule_sets_and_cosmos_ip_rules_map()
    {
        var ns = Map("microsoft.servicebus/namespaces", "Microsoft.ServiceBus/namespaces", "sb1", "{}", """{"name":"Premium"}""");
        Assert.Equal("Premium", ns.Sku);
        Assert.Equal($"{ns.Id}/networkRuleSets/default?api-version={ApiVersions.Messaging}", DiscoveryService.PaasRulesPath(ns));
        using (var doc = JsonDocument.Parse("""{"properties":{"defaultAction":"Deny","publicNetworkAccess":"Enabled","ipRules":[{"ipMask":"198.51.100.7","action":"Allow"}]}}"""))
            Mappers.ApplyNamespaceRules(ns, doc.RootElement);
        Assert.Equal(PaasAccess.Restricted, PaasExposure.Evaluate(ns));
        Assert.Equal(["198.51.100.7"], ns.IpRules);

        // No IP or VNet rules: open, even with defaultAction Deny. Deny-action IP rules don't count as allowed sources.
        var bare = Map("microsoft.eventhub/namespaces", "Microsoft.EventHub/namespaces", "eh1", "{}");
        using (var doc = JsonDocument.Parse("""{"properties":{"defaultAction":"Deny","ipRules":[{"ipMask":"203.0.113.5","action":"Deny"}],"virtualNetworkRules":[]}}"""))
            Mappers.ApplyNamespaceRules(bare, doc.RootElement);
        Assert.Empty(bare.IpRules);
        Assert.Equal(PaasAccess.Open, PaasExposure.Evaluate(bare));
        Assert.Single(PaasExposure.Entries(new Inventory { PaasServices = [bare] }, _ => ""));

        var cosmos = Map("microsoft.documentdb/databaseaccounts", "Microsoft.DocumentDB/databaseAccounts", "cos1",
            """{"publicNetworkAccess":"Enabled","ipRules":[{"ipAddressOrRange":"0.0.0.0"}],"isVirtualNetworkFilterEnabled":false}""");
        Assert.True(cosmos.AllowsAzureServices);
        Assert.Equal(PaasAccess.AzureServices, PaasExposure.Evaluate(cosmos));
        var cosmosOpen = Map("microsoft.documentdb/databaseaccounts", "Microsoft.DocumentDB/databaseAccounts", "cos2", """{"ipRules":[]}""");
        Assert.Equal(PaasAccess.Open, PaasExposure.Evaluate(cosmosOpen));

        var search = Map("microsoft.search/searchservices", "Microsoft.Search/searchServices", "srch1", """{"publicNetworkAccess":"enabled","networkRuleSet":{"ipRules":[]}}""");
        Assert.Equal(PaasAccess.Open, PaasExposure.Evaluate(search));
        var acr = Map("microsoft.containerregistry/registries", "Microsoft.ContainerRegistry/registries", "acr1",
            """{"publicNetworkAccess":"Enabled","networkRuleSet":{"defaultAction":"Deny","ipRules":[{"value":"203.0.113.9"}]}}""");
        Assert.Equal(PaasAccess.Restricted, PaasExposure.Evaluate(acr));
    }

    [Fact]
    public void A_private_endpoint_next_to_an_open_endpoint_is_called_out()
    {
        var s = Map("microsoft.keyvault/vaults", "Microsoft.KeyVault/vaults", "kv2",
            """{"publicNetworkAccess":"Enabled","networkAcls":{"defaultAction":"Allow"},"privateEndpointConnections":[{"id":"a"}]}""");
        Assert.Equal(1, s.PrivateEndpointCount);
        Assert.Contains("private endpoint", PaasExposure.Entries(new Inventory { PaasServices = [s] }, _ => "").Single().Why);
    }

    [Fact]
    public void Exposure_lists_paas_rows_and_notes_snapshots_that_never_read_them()
    {
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.PaasServices.Add(new PaasService { Id = Id("Microsoft.Storage/storageAccounts", "stx"), Name = "stx", Type = "microsoft.storage/storageaccounts", DefaultAction = "Allow" });
        var analyzer = new ExposureAnalyzer(new NetworkIndex(snap.Inventory));
        Assert.Contains(analyzer.Run(), e => e.Kind == ExposureKind.PaasPublic && e.Entry == "stx");
        Assert.DoesNotContain(analyzer.Notes, n => n.Contains("PaaS"));

        snap.Inventory.PaasRead = false;
        snap.Inventory.PaasServices.Clear();
        analyzer = new ExposureAnalyzer(new NetworkIndex(snap.Inventory));
        analyzer.Run();
        Assert.Contains(analyzer.Notes, n => n.Contains("PaaS public endpoints") && n.Contains("weren't read"));
    }

    [Fact]
    public void The_resource_graph_query_asks_for_the_paas_types()
    {
        foreach (var t in Mappers.PaasTypes) Assert.Contains($"'{t}'", DiscoveryService.GraphQuery);
        var script = Offline.CollectionScript.PowerShell(new());
        Assert.Contains("microsoft.storage/storageaccounts", script);
        Assert.Contains($"$ApiSql = '{ApiVersions.Sql}'", script);
        Assert.Contains("paas = $true", script);
    }

    [Fact]
    public void Redaction_hides_paas_names_and_addresses_but_keeps_the_verdict()
    {
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.PaasServices.Add(new PaasService
        {
            Id = Id("Microsoft.Storage/storageAccounts", "contosofinance"), Name = "contosofinance", Type = "microsoft.storage/storageaccounts",
            PublicNetworkAccess = "Enabled", DefaultAction = "Deny", IpRules = ["198.51.100.0/24"],
        });
        Analyzer.Analyze(snap);
        var red = new SnapshotRedactor().Redact(snap);
        var json = JsonSerializer.Serialize(red, Snapshot.Json);
        Assert.DoesNotContain("contosofinance", json);
        Assert.DoesNotContain("198.51.100.0/24", json);
        var s = red.Inventory.PaasServices.Single();
        Assert.Equal(("Enabled", "Deny"), (s.PublicNetworkAccess, s.DefaultAction));
        Assert.Equal(PaasAccess.Restricted, PaasExposure.Evaluate(s));
    }
}
