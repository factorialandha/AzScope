using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class EntryExposureTests
{
    const string Sub = "00000000-0000-0000-0000-0000000000bb";
    static string Id(string provider, string name) => $"/subscriptions/{Sub}/resourceGroups/rg-web/providers/{provider}/{name}";

    static JsonElement Row(string type, string provider, string name, string props, string sku = "null", string kind = "")
    {
        using var doc = JsonDocument.Parse($$"""{"id":"{{Id(provider, name)}}","name":"{{name}}","type":"{{type}}","kind":"{{kind}}","location":"uksouth","sku":{{sku}},"properties":{{props}}}""");
        return doc.RootElement.Clone();
    }

    static JsonElement Json(string s) { using var d = JsonDocument.Parse(s); return d.RootElement.Clone(); }

    static WebEntry Site(string configJson, string props = """{"publicNetworkAccess":"Enabled","defaultHostName":"app1.azurewebsites.net"}""")
    {
        var w = Mappers.WebApp(Row("Microsoft.Web/sites", "Microsoft.Web/sites", "app1", props, kind: "app"));
        if (configJson.Length > 0) Mappers.ApplySiteConfig(w, Json(configJson));
        return w;
    }

    [Fact]
    public void A_site_with_the_allow_all_rule_is_open_and_a_finding()
    {
        var w = Site("""{"properties":{"ipSecurityRestrictions":[{"ipAddress":"Any","action":"Allow","priority":2147483647,"name":"Allow all"}]}}""");
        var inv = new Inventory { WebApps = [w] };
        Assert.Equal(EntryExposure.AppAccess.Open, EntryExposure.Evaluate(w, inv).Access);
        var e = Assert.Single(EntryExposure.Entries(inv, _ => "sub"));
        Assert.Equal((ExposureKind.WebApp, ExposureRisk.Medium, true), (e.Kind, e.Risk, e.Unfiltered));
        Assert.Equal("app1.azurewebsites.net", e.PublicIp);
        Assert.All(e.Hops, h => Assert.Null(h.ResourceId));
        Assert.Equal("WEBAPP-PUBLIC-DIRECT", Assert.Single(EntryExposure.Findings(inv)).Code);
    }

    [Fact]
    public void A_site_whose_restrictions_were_not_read_is_not_checked()
    {
        var w = Site("");
        Assert.True(DiscoveryService.NeedsSiteConfig(w, new Inventory()));
        Assert.Equal($"{w.Id}/config/web?api-version={ApiVersions.Web}", DiscoveryService.SiteConfigPath(w));
        var e = Assert.Single(EntryExposure.Entries(new Inventory { WebApps = [w] }, _ => ""));
        Assert.Equal(("Not checked", Evidence.Inferred), (e.InFront, e.Evidence));
        Assert.Empty(EntryExposure.Findings(new Inventory { WebApps = [w] }));
    }

    [Fact]
    public void Public_access_off_is_private_and_needs_no_config_read()
    {
        var w = Site("", """{"publicNetworkAccess":"Disabled"}""");
        Assert.False(DiscoveryService.NeedsSiteConfig(w, new Inventory()));
        Assert.Empty(EntryExposure.Entries(new Inventory { WebApps = [w] }, _ => ""));
    }

    [Fact]
    public void A_private_endpoint_with_public_access_unset_is_private_and_needs_no_config_read()
    {
        var w = Site("", """{"defaultHostName":"app1.azurewebsites.net","privateEndpointConnections":[{"id":"pe1"}]}""");
        var inv = new Inventory { WebApps = [w] };
        Assert.False(DiscoveryService.NeedsSiteConfig(w, inv));
        Assert.Equal(EntryExposure.AppAccess.Private, EntryExposure.Evaluate(w, inv).Access);
        Assert.Empty(EntryExposure.Entries(inv, _ => ""));
        Assert.Empty(EntryExposure.Findings(inv));

        // Set to Enabled explicitly, the private endpoint no longer closes the public one.
        var on = Site("", """{"publicNetworkAccess":"Enabled","privateEndpointConnections":[{"id":"pe1"}]}""");
        Assert.True(DiscoveryService.NeedsSiteConfig(on, new Inventory { WebApps = [on] }));
    }

    [Fact]
    public void An_app_in_an_ilb_app_service_environment_is_private()
    {
        var aseId = Id("Microsoft.Web/hostingEnvironments", "ase-int");
        var ase = Mappers.HostingEnvironment(Row("Microsoft.Web/hostingEnvironments", "Microsoft.Web/hostingEnvironments", "ase-int", """{"internalLoadBalancingMode":"Web, Publishing"}"""));
        var ext = Mappers.HostingEnvironment(Row("Microsoft.Web/hostingEnvironments", "Microsoft.Web/hostingEnvironments", "ase-ext", """{"internalLoadBalancingMode":"None"}"""));
        Assert.Equal((aseId, true), (ase.Id, ase.Internal));
        Assert.False(ext.Internal);

        var w = Site("", $$$"""{"publicNetworkAccess":"Enabled","hostingEnvironmentProfile":{"id":"{{{aseId}}}"}}""");
        Assert.Equal(aseId, w.HostingEnvironmentId);
        var inv = new Inventory { WebApps = [w], AppServiceEnvironments = [ase, ext] };
        Assert.False(DiscoveryService.NeedsSiteConfig(w, inv));
        Assert.Equal(EntryExposure.AppAccess.Private, EntryExposure.Evaluate(w, inv).Access);
        Assert.Empty(EntryExposure.Findings(inv));

        var inExt = Site("", $$$"""{"publicNetworkAccess":"Enabled","hostingEnvironmentProfile":{"id":"{{{ext.Id}}}"}}""");
        Assert.True(DiscoveryService.NeedsSiteConfig(inExt, new Inventory { WebApps = [inExt], AppServiceEnvironments = [ase, ext] }));
    }

    [Fact]
    public void An_empty_restriction_list_from_resource_graph_still_needs_config_web()
    {
        var w = Site("", """{"publicNetworkAccess":"Enabled","siteConfig":{"ipSecurityRestrictions":[]}}""");
        Assert.False(w.RulesRead);
        Assert.True(DiscoveryService.NeedsSiteConfig(w, new Inventory()));
    }

    [Fact]
    public void An_open_kudu_site_on_a_restricted_app_is_its_own_entry_and_finding()
    {
        var w = Site("""{"properties":{"ipSecurityRestrictions":[{"ipAddress":"203.0.113.0/24","action":"Allow"}],"scmIpSecurityRestrictionsUseMain":false,"scmIpSecurityRestrictions":[{"ipAddress":"Any","action":"Allow","name":"Allow all"}]}}""");
        var inv = new Inventory { WebApps = [w] };
        Assert.Equal(EntryExposure.AppAccess.Restricted, EntryExposure.Evaluate(w, inv).Access);
        var rows = EntryExposure.Entries(inv, _ => "").ToList();
        Assert.Equal(2, rows.Count);
        Assert.Equal(("app1 (Kudu/SCM)", "app1.scm.azurewebsites.net", true), (rows[1].Entry, rows[1].PublicIp, rows[1].Unfiltered));
        Assert.Equal("WEBAPP-SCM-OPEN", Assert.Single(EntryExposure.Findings(inv)).Code);

        // Using the main site's rules (the default), the SCM site is not a separate entry.
        var same = Site("""{"properties":{"ipSecurityRestrictions":[{"ipAddress":"203.0.113.0/24","action":"Allow"}],"scmIpSecurityRestrictions":[{"ipAddress":"Any","action":"Allow"}]}}""");
        Assert.Single(EntryExposure.Entries(new Inventory { WebApps = [same] }, _ => ""));
        Assert.Empty(EntryExposure.Findings(new Inventory { WebApps = [same] }));
    }

    [Fact]
    public void Front_door_only_restrictions_are_low_with_the_header_and_medium_without()
    {
        var withHeader = Site("""{"properties":{"ipSecurityRestrictions":[{"ipAddress":"AzureFrontDoor.Backend","tag":"ServiceTag","action":"Allow","headers":{"x-azure-fdid":["1111"]}}]}}""");
        var noHeader = Site("""{"properties":{"ipSecurityRestrictions":[{"ipAddress":"AzureFrontDoor.Backend","tag":"ServiceTag","action":"Allow"}]}}""");
        Assert.Equal(EntryExposure.AppAccess.FrontDoorOnly, EntryExposure.Evaluate(withHeader, new()).Access);
        Assert.Equal(ExposureRisk.Low, EntryExposure.Entries(new Inventory { WebApps = [withHeader] }, _ => "").Single().Risk);
        Assert.Equal(ExposureRisk.Medium, EntryExposure.Entries(new Inventory { WebApps = [noHeader] }, _ => "").Single().Risk);
        Assert.Equal("WEBAPP-ANY-FRONTDOOR", Assert.Single(EntryExposure.Findings(new Inventory { WebApps = [noHeader] })).Code);
        Assert.Empty(EntryExposure.Findings(new Inventory { WebApps = [withHeader] }));
    }

    [Fact]
    public void Ip_rules_restrict_unless_the_default_action_still_allows()
    {
        var ip = Site("""{"properties":{"ipSecurityRestrictions":[{"ipAddress":"198.51.100.0/24","action":"Allow","name":"office"}]}}""");
        Assert.Equal(EntryExposure.AppAccess.Restricted, EntryExposure.Evaluate(ip, new()).Access);
        var leaky = Site("""{"properties":{"ipSecurityRestrictionsDefaultAction":"Allow","ipSecurityRestrictions":[{"ipAddress":"198.51.100.0/24","action":"Allow"}]}}""");
        Assert.Equal(EntryExposure.AppAccess.Open, EntryExposure.Evaluate(leaky, new()).Access);
        var vnetOnly = Site("""{"properties":{"ipSecurityRestrictions":[{"vnetSubnetResourceId":"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v/subnets/s","action":"Allow"}]}}""");
        Assert.Equal(EntryExposure.AppAccess.Private, EntryExposure.Evaluate(vnetOnly, new()).Access);
    }

    [Fact]
    public void An_open_origin_behind_front_door_is_a_bypass()
    {
        var w = Site("""{"properties":{"ipSecurityRestrictions":[]}}""");
        var fd = Mappers.FrontDoor(Row("Microsoft.Cdn/profiles", "Microsoft.Cdn/profiles", "afd1", "{}", """{"name":"Premium_AzureFrontDoor"}"""))!;
        Assert.Equal(DiscoveryService.FrontDoorPath(fd, "afdEndpoints"), $"{fd.Id}/afdEndpoints?api-version={ApiVersions.Cdn}");
        var waf = Id("Microsoft.Network/frontdoorWebApplicationFirewallPolicies", "wafprod");
        Mappers.ApplyFrontDoorDetail(fd,
            [Json("""{"properties":{"hostName":"afd1-abc.z01.azurefd.net"}}""")],
            [Json("""{"properties":{"parameters":{"type":"WebApplicationFirewall","wafPolicy":{"id":"__X__"}}}}""".Replace("__X__", waf))],
            [Json("""{"properties":{"hostName":"app1.azurewebsites.net"}}""")]);
        var inv = new Inventory { WebApps = [w], FrontDoors = [fd],
            FrontDoorWafPolicies = [Mappers.FrontDoorWaf(Row("Microsoft.Network/frontdoorWebApplicationFirewallPolicies", "Microsoft.Network/frontdoorWebApplicationFirewallPolicies", "wafprod", """{"policySettings":{"mode":"Prevention","enabledState":"Enabled"}}"""))] };
        var f = Assert.Single(EntryExposure.Findings(inv));
        Assert.Equal("ORIGIN-BYPASS", f.Code);
        Assert.Contains("Front Door afd1", f.Title);
        var fdRow = EntryExposure.Entries(inv, _ => "").Single(e => e.Kind == ExposureKind.FrontDoor);
        Assert.Equal(ExposureRisk.Low, fdRow.Risk);
        Assert.Equal("afd1-abc.z01.azurefd.net", fdRow.PublicIp);
    }

    [Fact]
    public void Front_door_without_waf_or_in_detection_is_flagged()
    {
        var fd = Mappers.FrontDoor(Row("microsoft.cdn/profiles", "Microsoft.Cdn/profiles", "afd2", "{}", """{"name":"Standard_AzureFrontDoor"}"""))!;
        Assert.False(fd.DetailRead);
        Assert.Empty(EntryExposure.Findings(new Inventory { FrontDoors = [fd] }));   // unread: a row, no finding
        Mappers.ApplyFrontDoorDetail(fd, [], [], []);
        Assert.Equal("FRONTDOOR-NO-WAF", Assert.Single(EntryExposure.Findings(new Inventory { FrontDoors = [fd] })).Code);

        var classic = Mappers.ClassicFrontDoor(Row("Microsoft.Network/frontDoors", "Microsoft.Network/frontDoors", "fdc",
            """{"frontendEndpoints":[{"properties":{"hostName":"fdc.azurefd.net","webApplicationFirewallPolicyLink":{"id":"__X__"}}}],"backendPools":[{"properties":{"backends":[{"address":"origin.example.com"}]}}]}""".Replace("__X__", Id("Microsoft.Network/frontdoorWebApplicationFirewallPolicies", "wafc"))));
        var inv = new Inventory { FrontDoors = [classic], FrontDoorWafPolicies = [new() { Id = Id("Microsoft.Network/frontdoorWebApplicationFirewallPolicies", "wafc"), Name = "wafc", Mode = "Detection" }] };
        Assert.Equal(["origin.example.com"], classic.OriginHostNames);
        Assert.Equal("FRONTDOOR-WAF-DETECTION", Assert.Single(EntryExposure.Findings(inv)).Code);
        Assert.Null(Mappers.FrontDoor(Row("microsoft.cdn/profiles", "Microsoft.Cdn/profiles", "cdn1", "{}", """{"name":"Standard_Microsoft"}""")));
    }

    [Fact]
    public void Container_apps_follow_ingress_and_environment()
    {
        var env = Id("Microsoft.App/managedEnvironments", "cae1");
        var app = Mappers.ContainerApp(Row("Microsoft.App/containerApps", "Microsoft.App/containerApps", "ca1",
            """{"managedEnvironmentId":"__X__","configuration":{"ingress":{"external":true,"fqdn":"ca1.uksouth.azurecontainerapps.io"}}}""".Replace("__X__", env)));
        var internalEnv = Mappers.ManagedEnvironment(Row("Microsoft.App/managedEnvironments", "Microsoft.App/managedEnvironments", "cae1", """{"vnetConfiguration":{"internal":true}}"""));
        Assert.Equal(EntryExposure.AppAccess.Open, EntryExposure.Evaluate(app, new()).Access);
        Assert.Equal(EntryExposure.AppAccess.Private, EntryExposure.Evaluate(app, new Inventory { ContainerAppsEnvironments = [internalEnv] }).Access);
        var restricted = Mappers.ContainerApp(Row("microsoft.app/containerapps", "Microsoft.App/containerApps", "ca2",
            """{"configuration":{"ingress":{"external":true,"ipSecurityRestrictions":[{"name":"office","ipAddressRange":"198.51.100.0/24","action":"Allow"}]}}}"""));
        Assert.Equal(EntryExposure.AppAccess.Restricted, EntryExposure.Evaluate(restricted, new()).Access);
        var denyOnly = Mappers.ContainerApp(Row("microsoft.app/containerapps", "Microsoft.App/containerApps", "ca3",
            """{"configuration":{"ingress":{"external":true,"ipSecurityRestrictions":[{"name":"bad","ipAddressRange":"203.0.113.0/24","action":"Deny"}]}}}"""));
        Assert.Equal(EntryExposure.AppAccess.Open, EntryExposure.Evaluate(denyOnly, new()).Access);
        var internalIngress = Mappers.ContainerApp(Row("microsoft.app/containerapps", "Microsoft.App/containerApps", "ca4", """{"configuration":{"ingress":{"external":false}}}"""));
        Assert.Equal(EntryExposure.AppAccess.Private, EntryExposure.Evaluate(internalIngress, new()).Access);
    }

    [Fact]
    public void Aks_api_servers_and_api_management()
    {
        var open = Mappers.Aks(Row("Microsoft.ContainerService/managedClusters", "Microsoft.ContainerService/managedClusters", "aks1",
            """{"apiServerAccessProfile":{"enablePrivateCluster":false},"networkProfile":{"outboundType":"userDefinedRouting"},"agentPoolProfiles":[{"vnetSubnetID":"/s/x"}]}"""));
        var ranged = Mappers.Aks(Row("Microsoft.ContainerService/managedClusters", "Microsoft.ContainerService/managedClusters", "aks2",
            """{"apiServerAccessProfile":{"authorizedIPRanges":["198.51.100.0/24"]}}"""));
        var priv = Mappers.Aks(Row("Microsoft.ContainerService/managedClusters", "Microsoft.ContainerService/managedClusters", "aks3",
            """{"apiServerAccessProfile":{"enablePrivateCluster":true}}"""));
        Assert.Equal("userDefinedRouting", open.OutboundType);
        var inv = new Inventory { AksClusters = [open, ranged, priv] };
        var rows = EntryExposure.Entries(inv, _ => "").Where(e => e.Kind == ExposureKind.AksApiServer).ToList();
        Assert.Equal(["aks1", "aks2"], rows.Select(r => r.Entry));
        Assert.Equal([ExposureRisk.Medium, ExposureRisk.Low], rows.Select(r => r.Risk));
        Assert.Equal("aks1", Assert.Single(EntryExposure.Findings(inv)).ResourceId.Split('/')[^1]);

        var ext = Mappers.Apim(Row("Microsoft.ApiManagement/service", "Microsoft.ApiManagement/service", "apim1", """{"virtualNetworkType":"None","publicIPAddresses":["20.1.2.3"]}""", """{"name":"Developer"}"""));
        var internalApim = Mappers.Apim(Row("Microsoft.ApiManagement/service", "Microsoft.ApiManagement/service", "apim2", """{"virtualNetworkType":"Internal"}"""));
        var apimRows = EntryExposure.Entries(new Inventory { ApiManagement = [ext, internalApim] }, _ => "").ToList();
        var a = Assert.Single(apimRows);
        Assert.Equal(("apim1", ExposureRisk.Low, "20.1.2.3"), (a.Entry, a.Risk, a.PublicIp));
        Assert.Empty(EntryExposure.Findings(new Inventory { ApiManagement = [ext] }));
    }

    [Fact]
    public void The_guard_refuses_app_settings_and_connection_strings()
    {
        Assert.True(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Get, "/subscriptions/x/resourceGroups/r/providers/Microsoft.Web/sites/a/config/web"));
        foreach (var page in new[] { "appsettings", "connectionstrings", "publishingcredentials", "authsettingsV2" })
            Assert.False(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Get, $"/subscriptions/x/resourceGroups/r/providers/Microsoft.Web/sites/a/config/{page}"));
    }

    [Fact]
    public void Query_script_and_redaction_cover_entry_points()
    {
        foreach (var t in Mappers.EntryTypes) Assert.Contains($"'{t}'", DiscoveryService.GraphQuery);
        var script = Offline.CollectionScript.PowerShell(new());
        Assert.Contains("/config/web?api-version=$ApiWeb", script);
        Assert.Contains("entryPoints = $true", script);
        Assert.DoesNotContain("appsettings", script, StringComparison.OrdinalIgnoreCase);

        var snap = SampleEstate.Create(analyze: false);
        var w = Site("""{"properties":{"ipSecurityRestrictions":[]}}""", """{"publicNetworkAccess":"Enabled","defaultHostName":"contoso-payroll.azurewebsites.net"}""");
        snap.Inventory.WebApps.Add(w);
        Analyzer.Analyze(snap);
        var red = new SnapshotRedactor().Redact(snap);
        Assert.DoesNotContain("contoso-payroll", JsonSerializer.Serialize(red, Snapshot.Json));
        Assert.Equal(EntryExposure.AppAccess.Open, EntryExposure.Evaluate(red.Inventory.WebApps.Single(), red.Inventory).Access);
    }

    [Fact]
    public void Older_snapshots_say_entry_points_were_not_read()
    {
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.EntryPointsRead = false;
        var a = new ExposureAnalyzer(new NetworkIndex(snap.Inventory));
        a.Run();
        Assert.Contains(a.Notes, n => n.StartsWith("App Service, Container Apps"));
    }
}
