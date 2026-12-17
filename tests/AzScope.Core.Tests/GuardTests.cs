using System.Net;
using System.Text;
using Azure.Core;
using AzScope.Core.Auth;
using AzScope.Core.Discovery;

namespace AzScope.Core.Tests;

public class GuardTests
{
    private const string Sub = "22222222-2222-4222-8222-222222222222";

    [Theory]
    [InlineData("GET", "/subscriptions/x/providers/Microsoft.Network/virtualNetworks", true)]
    [InlineData("POST", "/providers/Microsoft.ResourceGraph/resources", true)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/n/effectiveRouteTable", true)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/n/effectiveNetworkSecurityGroups", true)]
    [InlineData("PUT", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/n/effectiveNetworkSecurityGroups", false)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualNetworkGateways/g/getLearnedRoutes", true)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/NetworkWatcher_uksouth/nextHop", true)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/NetworkWatcher_uksouth/ipFlowVerify", true)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/NetworkWatcher_uksouth/packetCaptures/p", false)]
    [InlineData("PUT", "/subscriptions/x/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/NetworkWatcher_uksouth/connectionMonitors/m", false)]
    [InlineData("PUT", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/routeTables/rt", false)]
    [InlineData("DELETE", "/subscriptions/x/resourceGroups/r", false)]
    [InlineData("PATCH", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v", false)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualNetworkGateways/g/reset", false)]
    [InlineData("GET", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/connections/c/sharedkey", false)]
    public void Read_only_allow_list(string method, string path, bool allowed) =>
        Assert.Equal(allowed, ReadOnlyGuardHandler.IsAllowed(new HttpMethod(method), path));

    [Theory]
    [InlineData("POST", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Compute/virtualMachines/v/providers/Microsoft.Network/networkInterfaces/n/effectiveRouteTable", false)]
    [InlineData("POST", "/providers/Microsoft.Network/networkWatchers/w/nextHop", false)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualHubs/h/effectiveRoutes", true)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualHubs/h/bgpConnections/b/learnedRoutes", true)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/expressRouteCircuits/c/peerings/AzurePrivatePeering/routeTables/primary", true)]
    [InlineData("POST", "/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v/listNetworkManagerEffectiveSecurityAdminRules", true)]
    public void Read_only_posts_are_anchored_to_a_resource_in_a_resource_group(string method, string path, bool allowed) =>
        Assert.Equal(allowed, ReadOnlyGuardHandler.IsAllowed(new HttpMethod(method), path));

    // A resource id is joined into the request path. One that names another host must never carry the token there.
    [Theory]
    [InlineData("//evil.example/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/networkWatchers/w")]
    [InlineData("https://evil.example/subscriptions/x")]
    [InlineData("http://management.azure.com/subscriptions/x")]
    [InlineData("https://management.azure.com:8443/subscriptions/x")]
    [InlineData("https://management.azure.com.evil.example/subscriptions/x")]
    [InlineData("https://user@management.azure.com/subscriptions/x")]
    public async Task The_token_only_goes_to_Azure_Resource_Manager(string id)
    {
        var fake = new FakeArm();
        using var arm = new ArmClient(new FakeUserCredential(), null, inner: fake);
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => arm.GetAsync($"{id}?api-version=2024-05-01"));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => arm.PostLongRunningAsync($"{id}/nextHop?api-version=2024-05-01"));
        Assert.Empty(fake.Requests);
        Assert.True(ReadOnlyGuardHandler.IsArm(new Uri("https://management.azure.com/subscriptions/x")));
    }

    [Theory]
    [InlineData("http://graph.microsoft.com/v1.0/users")]
    [InlineData("https://graph.microsoft.com:444/v1.0/users")]
    [InlineData("https://graph.microsoft.com.evil.example/v1.0/users")]
    public void Graph_and_Log_Analytics_tokens_only_go_to_their_own_hosts_over_https(string url)
    {
        Assert.True(AzScope.Core.Access.GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri("https://graph.microsoft.com/v1.0/users")));
        Assert.False(AzScope.Core.Access.GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri(url)));
        const string query = "/v1/workspaces/11111111-2222-3333-4444-555555555555/query", body = "{\"query\":\"AuditLogs\"}";
        Assert.True(AzScope.Core.Access.LogAnalyticsReadOnlyGuard.IsAllowed(HttpMethod.Post, new Uri("https://api.loganalytics.io" + query), body));
        Assert.False(AzScope.Core.Access.LogAnalyticsReadOnlyGuard.IsAllowed(HttpMethod.Post, new Uri("http://api.loganalytics.io" + query), body));
        Assert.False(AzScope.Core.Access.LogAnalyticsReadOnlyGuard.IsAllowed(HttpMethod.Post, new Uri("https://api.loganalytics.io:8443" + query), body));
    }

    [Fact]
    public void An_offline_collection_cannot_read_files_beside_its_folder()
    {
        var root = Path.Combine(Path.GetTempPath(), "azan-guard-" + Guid.NewGuid().ToString("N"));
        var inside = Path.Combine(root, "collection");
        var beside = Path.Combine(root, "collection-other");
        Directory.CreateDirectory(inside); Directory.CreateDirectory(beside);
        try
        {
            File.WriteAllText(Path.Combine(beside, "x.json"), "{}");
            File.WriteAllText(Path.Combine(inside, "manifest.json"),
                $$"""{"tool":"{{AzScope.Core.Offline.OfflineImport.FormatName}}","format":1,"calls":[{"method":"GET","path":"/subscriptions","status":200,"file":"../collection-other/x.json"}]}""");
            var ex = Assert.Throws<InvalidDataException>(() => AzScope.Core.Offline.OfflineImport.Load(inside));
            Assert.Contains("missing", ex.Message);
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public void Scope_guard_only_allows_the_scanned_subscription()
    {
        var g = new ScopeGuardHandler(Sub);
        Assert.True(g.IsAllowed($"/subscriptions/{Sub}/resourceGroups/rg"));
        Assert.False(g.IsAllowed("/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg"));
        Assert.False(g.IsAllowed("/tenants"));
        Assert.False(g.IsAllowed("/subscriptions"));
        var followed = "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/hub";
        g.AllowResource(followed);
        Assert.True(g.IsAllowed(followed));
        Assert.False(g.IsAllowed("/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/other"));
    }

    [Fact]
    public async Task Single_subscription_scan_never_lists_tenants_or_other_subscriptions()
    {
        var fake = new FakeArm();
        using var arm = new ArmClient(new FakeUserCredential(), Sub, inner: fake);
        var snap = await new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = Sub });
        Assert.DoesNotContain(fake.Requests, r => r.StartsWith("GET /tenants") || r.StartsWith("GET /subscriptions?"));
        Assert.All(fake.Requests, r => Assert.True(r.Contains($"/subscriptions/{Sub}") || r.Contains("ResourceGraph"), r));
        Assert.All(fake.GraphBodies, b => Assert.Contains($"\"subscriptions\":[\"{Sub}\"]", b));
        Assert.Equal("Scope: sub-app-prod only", snap.Meta.Scope.Describe());
        Assert.Equal("user@contoso.example", snap.Meta.ScannedBy);
        Assert.Single(snap.Inventory.VirtualNetworks);
        Assert.Contains(snap.Inventory.ExternalReferences, e => e.Name == "vnet-hub-uks");
    }

    [Fact]
    public async Task App_tokens_are_refused()
    {
        using var arm = new ArmClient(new FakeUserCredential(app: true), Sub, inner: new FakeArm());
        await Assert.ThrowsAsync<InvalidOperationException>(() => arm.GetAsync($"/subscriptions/{Sub}?api-version=x"));
    }

    [Fact]
    public async Task Subscription_name_is_rejected_in_single_mode()
    {
        using var arm = new ArmClient(new FakeUserCredential(), "sub-app-prod", inner: new FakeArm());
        await Assert.ThrowsAsync<ArgumentException>(() => new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = "sub-app-prod" }));
    }

    private sealed class FakeUserCredential(bool app = false) : TokenCredential
    {
        private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        private string Jwt => $"{B64("{\"alg\":\"none\"}")}.{B64(app ? "{\"idtyp\":\"app\",\"roles\":[\"x\"]}" : "{\"upn\":\"user@contoso.example\",\"scp\":\"user_impersonation\"}")}.sig";
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) => new(Jwt, DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }

    private sealed class FakeArm : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        public List<string> GraphBodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var path = req.RequestUri!.AbsolutePath;
            Requests.Add($"{req.Method} {req.RequestUri.PathAndQuery}");
            string body = "{}";
            if (path == $"/subscriptions/{Sub}")
                body = $"{{\"subscriptionId\":\"{Sub}\",\"displayName\":\"sub-app-prod\",\"tenantId\":\"t1\"}}";
            else if (path.EndsWith("/providers/Microsoft.Authorization/permissions"))
                body = "{\"value\":[{\"actions\":[\"*/read\"],\"notActions\":[]}]}";
            else if (path.Contains("ResourceGraph"))
            {
                GraphBodies.Add(await req.Content!.ReadAsStringAsync(ct));
                body = $$$$$$"""
                {"data":[{"id":"/subscriptions/{{{{{{Sub}}}}}}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-app","name":"vnet-app","type":"microsoft.network/virtualnetworks","location":"uksouth",
                  "properties":{"addressSpace":{"addressPrefixes":["10.10.0.0/16"]},
                    "subnets":[{"id":"/subscriptions/{{{{{{Sub}}}}}}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-app/subnets/snet-a","name":"snet-a","properties":{"addressPrefix":"10.10.1.0/24"}}],
                    "virtualNetworkPeerings":[{"id":"/subscriptions/{{{{{{Sub}}}}}}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-app/virtualNetworkPeerings/p","name":"p",
                      "properties":{"peeringState":"Connected","useRemoteGateways":true,"remoteVirtualNetwork":{"id":"/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-hub/providers/Microsoft.Network/virtualNetworks/vnet-hub-uks"},"remoteAddressSpace":{"addressPrefixes":["10.0.0.0/16"]}}}]}}]}
                """;
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }
    }
}
