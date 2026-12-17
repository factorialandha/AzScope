using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>App Service deployment slots as entry points of their own, and Front Door WAF per endpoint, route and domain.</summary>
public class SlotAndFrontDoorWafTests
{
    const string Sub = "00000000-0000-0000-0000-0000000000cc";
    static readonly string Rg = $"/subscriptions/{Sub}/resourceGroups/rg-web/providers";
    static readonly string App = $"{Rg}/Microsoft.Web/sites/app1";
    static readonly string Afd = $"{Rg}/Microsoft.Cdn/profiles/afd1";
    static string Waf(string name) => $"{Rg}/Microsoft.Network/frontdoorWebApplicationFirewallPolicies/{name}";

    static JsonElement Json(string s) { using var d = JsonDocument.Parse(s); return d.RootElement.Clone(); }

    static WebEntry Site(string id, string name, string type, string props, string? config)
    {
        var w = Mappers.WebApp(Json($$"""{"id":"{{id}}","name":"{{name}}","type":"{{type}}","kind":"app","location":"uksouth","properties":{{props}}}"""));
        if (config is not null) Mappers.ApplySiteConfig(w, Json(config));
        return w;
    }

    const string AllowAll = """{"properties":{"ipSecurityRestrictions":[{"ipAddress":"Any","action":"Allow","name":"Allow all"}]}}""";
    const string OfficeOnly = """{"properties":{"ipSecurityRestrictions":[{"ipAddress":"203.0.113.0/24","action":"Allow","name":"office"}]}}""";

    static WebEntry Prod(string? config) => Site(App, "app1", "Microsoft.Web/sites",
        """{"publicNetworkAccess":"Enabled","defaultHostName":"app1.azurewebsites.net"}""", config);
    static WebEntry Slot(string? config, string props = """{"publicNetworkAccess":"Enabled","defaultHostName":"app1-staging.azurewebsites.net"}""") =>
        Site(App + "/slots/staging", "app1/staging", "Microsoft.Web/sites/slots", props, config);

    [Fact]
    public void A_slot_is_read_as_its_own_app_with_its_own_config()
    {
        var slot = Slot(null);
        Assert.True(slot.IsSlot);
        Assert.Equal(("microsoft.web/sites/slots", App, "staging", "app1/staging"), (slot.Type, slot.ParentSiteId, slot.SlotName, slot.Name));
        Assert.True(DiscoveryService.NeedsSiteConfig(slot, new Inventory()));
        Assert.Equal($"{App}/slots/staging/config/web?api-version={ApiVersions.Web}", DiscoveryService.SiteConfigPath(slot));
        Assert.Contains("'microsoft.web/sites/slots'", DiscoveryService.GraphQuery);
        Assert.False(Prod(null).IsSlot);
        // Resource Graph may give only the slot's own name: it still reads as part of its app.
        Assert.Equal("app1/staging", Site(App + "/slots/staging", "staging", "microsoft.web/sites/slots", "{}", null).Name);
        // The guard refuses a slot's secret config pages as it does the app's.
        Assert.False(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Get, $"{App}/slots/staging/config/appsettings"));
    }

    [Fact]
    public void An_open_slot_of_a_restricted_app_is_a_finding_that_names_the_gap()
    {
        var inv = new Inventory { WebApps = [Prod(OfficeOnly), Slot(AllowAll)] };
        var f = Assert.Single(EntryExposure.Findings(inv));
        Assert.Equal(("WEBAPP-SLOT-OPEN", Severity.Medium, App + "/slots/staging"), (f.Code, f.Severity, f.ResourceId));
        Assert.Equal("Deployment slot app1/staging is open to the internet", f.Title);
        Assert.Contains("Production (app1) is restricted", f.Detail);
        Assert.Contains("app1-staging.azurewebsites.net", f.Detail);

        var rows = EntryExposure.Entries(inv, _ => "sub").ToList();
        var row = rows.Single(e => e.EntryResourceId == App + "/slots/staging");
        Assert.Equal(("app1/staging", ExposureRisk.Medium, true), (row.Entry, row.Risk, row.Unfiltered));
        Assert.StartsWith("App Service app deployment slot", row.Target);
        Assert.Contains("goes around them", row.Why);
    }

    [Fact]
    public void Slots_follow_their_own_public_access_private_endpoints_and_restrictions()
    {
        // Production open: both are findings, each of its own kind.
        var both = new Inventory { WebApps = [Prod(AllowAll), Slot(AllowAll)] };
        Assert.Equal(["WEBAPP-PUBLIC-DIRECT", "WEBAPP-SLOT-OPEN"], EntryExposure.Findings(both).Select(f => f.Code).Order());
        Assert.DoesNotContain("Production", EntryExposure.Findings(both).Single(f => f.Code == "WEBAPP-SLOT-OPEN").Detail);

        // A slot with public access off, or with its own private endpoint and access unset, is private and needs no read.
        var off = Slot(null, """{"publicNetworkAccess":"Disabled"}""");
        var pe = Slot(null, """{"privateEndpointConnections":[{"id":"pe1"}]}""");
        foreach (var s in new[] { off, pe })
        {
            Assert.False(DiscoveryService.NeedsSiteConfig(s, new Inventory()));
            Assert.DoesNotContain(EntryExposure.Entries(new Inventory { WebApps = [Prod(OfficeOnly), s] }, _ => ""), e => e.EntryResourceId == s.Id);
        }
        // Production's private endpoint doesn't make the slot private.
        var prodPe = Site(App, "app1", "Microsoft.Web/sites", """{"privateEndpointConnections":[{"id":"pe1"}]}""", null);
        var inv = new Inventory { WebApps = [prodPe, Slot(AllowAll)] };
        var f = Assert.Single(EntryExposure.Findings(inv));
        Assert.Equal("WEBAPP-SLOT-OPEN", f.Code);
        Assert.Contains("Production (app1) is private", f.Detail);

        // A restricted slot is a low row and no finding.
        var restricted = new Inventory { WebApps = [Prod(OfficeOnly), Slot(OfficeOnly)] };
        Assert.Empty(EntryExposure.Findings(restricted));
        Assert.All(EntryExposure.Entries(restricted, _ => ""), e => Assert.Equal(ExposureRisk.Low, e.Risk));
    }

    [Fact]
    public void A_slot_private_endpoint_listed_on_the_production_site_belongs_to_the_slot()
    {
        // The slot's endpoint is made on the site with group id sites-staging; the site has none of its own.
        var prod = Site(App, "app1", "Microsoft.Web/sites",
            """{"defaultHostName":"app1.azurewebsites.net","privateEndpointConnections":[{"id":"pe-slot","properties":{"groupIds":["sites-staging"],"privateLinkServiceConnectionState":{"status":"Approved"}}}]}""", null);
        Assert.Equal((0, "staging"), (prod.PrivateEndpointCount, prod.SlotPrivateEndpoints.Single()));
        var slot = Slot(null, """{"defaultHostName":"app1-staging.azurewebsites.net"}""");
        var inv = new Inventory { WebApps = [prod, slot] };
        // Public access unset: production is public (it needs its config read), and the slot is private (it doesn't).
        Assert.True(DiscoveryService.NeedsSiteConfig(prod, inv));
        Assert.False(DiscoveryService.NeedsSiteConfig(slot, inv));
        Assert.Equal(1, EntryExposure.PrivateEndpoints(slot, inv));
        Mappers.ApplySiteConfig(prod, Json(AllowAll));
        Assert.Equal("WEBAPP-PUBLIC-DIRECT", Assert.Single(EntryExposure.Findings(inv)).Code);

        // A connection for the site itself (group id sites, or none) still counts for the site.
        var own = Site(App, "app1", "Microsoft.Web/sites", """{"privateEndpointConnections":[{"id":"a","properties":{"groupIds":["sites"]}},{"id":"b"}]}""", null);
        Assert.Equal((2, 0), (own.PrivateEndpointCount, own.SlotPrivateEndpoints.Count));
    }

    // ---- Front Door, per endpoint ----

    static string Q(string s) => s.Replace('\'', '"');
    static string Ref(string id) => Q("{'id':'") + id + Q("'}");
    static string Values(params string[] items) => Q("{'value':[") + string.Join(",", items) + "]}";

    static FrontDoorProfile Profile(string policies, params (string Endpoint, bool Enabled, string Routes)[] endpoints)
    {
        var fd = Mappers.FrontDoor(Json(Q("{'id':'" + Afd + "','name':'afd1','type':'microsoft.cdn/profiles','location':'global','sku':{'name':'Premium_AzureFrontDoor'},'properties':{}}")))!;
        var eps = endpoints.Select(e => Json(Q("{'id':'" + Afd + "/afdEndpoints/" + e.Endpoint + "','name':'" + e.Endpoint + "','properties':{'hostName':'"
            + e.Endpoint + ".z01.azurefd.net','enabledState':'" + (e.Enabled ? "Enabled" : "Disabled") + "'}}"))).ToList();
        var sp = Json(policies).GetProperty("value").EnumerateArray().ToList();
        Mappers.ApplyFrontDoorDetail(fd, eps, sp, [Json(Q("{'properties':{'hostName':'app1.azurewebsites.net'}}"))]);
        var routes = endpoints.ToDictionary(e => $"{Afd}/afdEndpoints/{e.Endpoint}", e => Json(e.Routes).GetProperty("value").EnumerateArray().ToList());
        var domains = Json(Values(
                Q("{'id':'" + Afd + "/customDomains/www','name':'www','properties':{'hostName':'www.contoso.example'}}"),
                Q("{'id':'" + Afd + "/customDomains/api','name':'api','properties':{'hostName':'api.contoso.example'}}")))
            .GetProperty("value").EnumerateArray().ToList();
        Mappers.ApplyFrontDoorRoutes(fd, eps, routes, domains, sp,
            new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { [$"{Afd}/originGroups/og1"] = ["app1.azurewebsites.net"] });
        return fd;
    }

    static string Route(string endpoint, string name, bool linkDefault, string[] custom, bool enabled = true) =>
        Q("{'id':'" + Afd + "/afdEndpoints/" + endpoint + "/routes/" + name + "','name':'" + name + "','properties':{'linkToDefaultDomain':'"
          + (linkDefault ? "Enabled" : "Disabled") + "','enabledState':'" + (enabled ? "Enabled" : "Disabled") + "','customDomains':[")
        + string.Join(",", custom.Select(c => Ref($"{Afd}/customDomains/{c}"))) + Q("],'originGroup':") + Ref($"{Afd}/originGroups/og1") + "}}";

    static string Policy(string waf, string associations, bool profileLevel = false) =>
        Q("{'name':'sp-" + waf + "','properties':{'parameters':{'type':'WebApplicationFirewall','isProfileLevel':" + (profileLevel ? "true" : "false")
          + ",'wafPolicy':") + Ref(Waf(waf)) + Q(",'associations':[") + associations + "]}}}";

    static string Domains(string path, params string[] ids) =>
        Q("{'domains':[") + string.Join(",", ids.Select(Ref)) + Q("],'patternsToMatch':['" + path + "']}");

    static string RouteAssociation(string routeId) => Q("{'routes':[") + Ref(routeId) + Q("],'domains':[],'patternsToMatch':['/*']}");

    static Inventory Inv(FrontDoorProfile fd) => new()
    {
        FrontDoors = [fd],
        FrontDoorWafPolicies =
        [
            new() { Id = Waf("prevent"), Name = "prevent", Mode = "Prevention" },
            new() { Id = Waf("detect"), Name = "detect", Mode = "Detection" },
        ],
    };

    [Fact]
    public void A_waf_on_one_domain_leaves_the_other_domain_of_the_same_route_open()
    {
        var fd = Profile(Values(Policy("prevent", Domains("/*", $"{Afd}/customDomains/www"))),
            ("ep1", true, Values(Route("ep1", "web", true, ["www"]))));
        Assert.True(fd.RoutesRead);
        Assert.Equal($"{Afd}/afdEndpoints/ep1/routes?api-version={ApiVersions.CdnRoutes}", DiscoveryService.FrontDoorRoutesPath(fd.Endpoints[0].Id));
        var inv = Inv(fd);
        var f = Assert.Single(EntryExposure.Findings(inv));
        Assert.Equal(("FRONTDOOR-NO-WAF", Severity.Medium, Afd), (f.Code, f.Severity, f.ResourceId));
        Assert.Equal("Front Door afd1 endpoint ep1 has no WAF on ep1.z01.azurefd.net", f.Title);
        Assert.Contains("Route web forwards internet traffic for ep1.z01.azurefd.net to app1.azurewebsites.net", f.Detail);
        var row = Assert.Single(EntryExposure.Entries(inv, _ => ""));
        Assert.Equal(("afd1 / ep1", "WAF on 1 of 2 domain routes", ExposureRisk.Medium, false), (row.Entry, row.InFront, row.Risk, row.Unfiltered));
        Assert.Equal("ep1.z01.azurefd.net, www.contoso.example", row.PublicIp);
    }

    [Fact]
    public void Route_scope_wins_over_domain_scope_which_wins_over_the_profile()
    {
        var fd = Profile(Values(
                Policy("detect", Domains("/*", $"{Afd}/customDomains/www")),
                Policy("prevent", RouteAssociation($"{Afd}/afdEndpoints/ep1/routes/web")),
                Policy("prevent", "", profileLevel: true)),
            ("ep1", true, Values(Route("ep1", "web", false, ["www"]))),
            ("ep2", true, Values(Route("ep2", "api", true, ["api"]))));
        var d1 = fd.Endpoints[0].Routes.Single().Domains.Single();
        Assert.Equal(("www.contoso.example", "route", Waf("prevent")), (d1.Domain, d1.Scope, d1.WafPolicyId));
        Assert.All(fd.Endpoints[1].Routes.Single().Domains, d => Assert.Equal("profile", d.Scope));
        var inv = Inv(fd);
        Assert.Empty(EntryExposure.Findings(inv));
        Assert.All(EntryExposure.Entries(inv, _ => ""), e => Assert.Equal((ExposureRisk.Low, "WAF policy prevent"), (e.Risk, e.InFront)));
    }

    [Fact]
    public void Detection_partial_paths_disabled_endpoints_and_routes()
    {
        var fd = Profile(Values(
                Policy("detect", Domains("/*", $"{Afd}/afdEndpoints/ep1")),
                Policy("prevent", Domains("/api/*", $"{Afd}/customDomains/api"))),
            ("ep1", true, Values(Route("ep1", "web", true, []), Route("ep1", "old", false, ["www"], enabled: false))),
            ("ep2", true, Values(Route("ep2", "api", false, ["api"]))),
            ("ep3", false, Values(Route("ep3", "dark", true, []))));
        var findings = EntryExposure.Findings(Inv(fd)).ToList();
        // ep1: the disabled route's domain doesn't count; the live one only detects.
        var detect = Assert.Single(findings, f => f.Code == "FRONTDOOR-WAF-DETECTION");
        Assert.Equal(("Front Door afd1 endpoint ep1 WAF only detects", Severity.Low), (detect.Title, detect.Severity));
        // ep2: prevention on /api/* only, so the rest of the domain has no WAF.
        var partial = Assert.Single(findings, f => f.Code == "FRONTDOOR-NO-WAF");
        Assert.Contains("api.contoso.example (WAF prevent only on /api/*)", partial.Detail);
        // ep3 is disabled: it serves nothing, so no row and no finding.
        var rows = EntryExposure.Entries(Inv(fd), _ => "").ToList();
        Assert.Equal(["afd1 / ep1", "afd1 / ep2"], rows.Select(e => e.Entry));
        Assert.EndsWith("1 disabled route isn't counted: old.", rows[0].Why);
    }

    [Fact]
    public void A_policy_outside_the_scan_is_named_but_not_judged()
    {
        var fd = Profile(Values(Policy("elsewhere", Domains("/*", $"{Afd}/afdEndpoints/ep1"))), ("ep1", true, Values(Route("ep1", "web", true, []))));
        var inv = Inv(fd);
        Assert.Empty(EntryExposure.Findings(inv));
        var row = Assert.Single(EntryExposure.Entries(inv, _ => ""));
        Assert.Equal(("WAF policy elsewhere, mode not read", ExposureRisk.Medium), (row.InFront, row.Risk));
    }

    [Fact]
    public void Without_routes_the_profile_level_view_stays()
    {
        var fd = Mappers.FrontDoor(Json(Q("{'id':'" + Afd + "','name':'afd1','type':'microsoft.cdn/profiles','sku':{'name':'Standard_AzureFrontDoor'},'properties':{}}")))!;
        Mappers.ApplyFrontDoorDetail(fd, [], [], []);
        Assert.False(fd.RoutesRead);
        Assert.Equal("Front Door afd1 has no WAF policy", Assert.Single(EntryExposure.Findings(new Inventory { FrontDoors = [fd] })).Title);
    }

    [Fact]
    public void Classic_front_door_is_judged_per_frontend_endpoint()
    {
        var fdId = $"{Rg}/Microsoft.Network/frontDoors/fdc";
        string Fe(string name, string host, string? waf) => Q("{'id':'" + fdId + "/frontendEndpoints/" + name + "','name':'" + name + "','properties':{'hostName':'" + host + "'"
            + (waf is null ? "" : ",'webApplicationFirewallPolicyLink':" + Ref(waf)) + "}}");
        var row = Q("{'id':'" + fdId + "','name':'fdc','type':'microsoft.network/frontdoors','location':'global','properties':{'frontendEndpoints':[")
            + Fe("main", "fdc.azurefd.net", Waf("prevent")) + "," + Fe("legacy", "legacy.contoso.example", null)
            + Q("],'routingRules':[{'id':'" + fdId + "/routingRules/all','name':'all','properties':{'enabledState':'Enabled','frontendEndpoints':[")
            + Ref(fdId + "/frontendEndpoints/main") + "," + Ref(fdId + "/frontendEndpoints/legacy")
            + Q("],'routeConfiguration':{'backendPool':") + Ref(fdId + "/backendPools/web") + "}}}]"
            + Q(",'backendPools':[{'id':'" + fdId + "/backendPools/web','properties':{'backends':[{'address':'app1.azurewebsites.net'}]}}]}}");
        var classic = Mappers.ClassicFrontDoor(Json(row));
        Assert.True(classic.RoutesRead);
        var inv = new Inventory { FrontDoors = [classic], FrontDoorWafPolicies = [new() { Id = Waf("prevent"), Name = "prevent", Mode = "Prevention" }] };
        var f = Assert.Single(EntryExposure.Findings(inv));
        Assert.Equal("Front Door fdc endpoint legacy has no WAF policy", f.Title);
        Assert.Contains("app1.azurewebsites.net", f.Detail);
        Assert.Equal([ExposureRisk.Low, ExposureRisk.Medium], EntryExposure.Entries(inv, _ => "").Select(e => e.Risk));
    }

    [Fact]
    public void The_script_reads_slots_routes_custom_domains_and_waf_scope()
    {
        var script = Offline.CollectionScript.PowerShell(new());
        Assert.Contains("RowsOf 'microsoft.web/sites/slots'", script);
        Assert.Contains("/routes?api-version=$ApiCdnRoutes", script);
        Assert.Contains("/customDomains?api-version=$ApiCdnRoutes", script);
        Assert.Contains("/securityPolicies?api-version=$ApiCdnRoutes", script);
        Assert.Contains($"$ApiCdnRoutes = '{ApiVersions.CdnRoutes}'", script);
        Assert.Contains("frontDoorRoutes = $true", script);
    }

    [Fact]
    public void Redaction_hides_slot_and_front_door_domain_names()
    {
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.WebApps.AddRange([Prod(OfficeOnly), Slot(AllowAll)]);
        var fd = Profile(Values(), ("ep1", true, Values(Route("ep1", "web", true, ["www"]))));
        snap.Inventory.FrontDoors.Add(fd);
        Analyzer.Analyze(snap);
        var red = new SnapshotRedactor().Redact(snap);
        var json = JsonSerializer.Serialize(red, Snapshot.Json);
        Assert.DoesNotContain("www.contoso.example", json);
        Assert.DoesNotContain("ep1.z01.azurefd.net", json);
        Assert.DoesNotContain("app1-staging", json);
        Assert.Contains(red.Findings, f => f.Code == "WEBAPP-SLOT-OPEN");
        Assert.Contains(red.Findings, f => f.Code == "FRONTDOOR-NO-WAF");
    }
}
