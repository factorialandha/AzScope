using System.Net;
using System.Text;
using Azure.Core;
using AzScope.Core.Discovery;
using AzScope.Core.Layout;
using AzScope.Core.Model;
using AzScope.Core.Offline;

namespace AzScope.Core.Tests;

/// <summary>
/// Following references out of the scan scope: a resource the user can't read (no access, another tenant, gone)
/// must never fail the scan. It is marked not readable, named in a scan warning with the read it needs, and the scan goes on.
/// </summary>
public class OutOfScopeAccessTests
{
    private const string Sub = "22222222-2222-4222-8222-222222222222";
    private const string Other = "11111111-1111-4111-8111-111111111111";
    private static readonly string Hub = $"/subscriptions/{Other}/resourceGroups/rg-hub/providers/Microsoft.Network/virtualNetworks/vnet-hub-uks";
    private static readonly string Rt = $"/subscriptions/{Other}/resourceGroups/rg-hub/providers/Microsoft.Network/routeTables/rt-shared";

    public static TheoryData<int, string, string> Refusals => new()
    {
        { 403, "AuthorizationFailed", "no read access" },
        { 401, "InvalidAuthenticationTokenTenant", "in another tenant" },
        { 404, "ResourceNotFound", "not found" },
        { 400, "BadRequest", "not readable (400)" },
    };

    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task An_unreadable_reference_is_skipped_with_a_warning_and_the_scan_carries_on(int status, string code, string reason)
    {
        var fake = new FakeArm(status, code);
        using var arm = new ArmClient(new FakeUser(), Sub, inner: fake);
        var snap = await new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = Sub, FollowReferences = true });

        // The rest of the scan, and the other reference, were still read.
        Assert.Contains(snap.Inventory.VirtualNetworks, v => v.Name == "vnet-app");
        Assert.Contains(snap.Inventory.RouteTables, r => r.Name == "rt-shared");
        Assert.DoesNotContain(snap.Inventory.VirtualNetworks, v => v.Name == "vnet-hub-uks");

        var hub = Assert.Single(snap.Inventory.ExternalReferences, e => e.Id == Hub);
        Assert.False(hub.Followed);
        Assert.True(hub.NotReadable);
        Assert.Equal(reason, hub.Reason);

        var warning = Assert.Single(snap.Meta.Warnings, w => w.Contains("vnet-hub-uks"));
        Assert.Contains(Other, warning);
        Assert.Contains("referenced by", warning);
        if (status == 403) Assert.Contains("Microsoft.Network/virtualNetworks/read", warning);
        if (status == 401) Assert.Contains("another Microsoft Entra tenant", warning);

        // The diagram draws it as a placeholder that says why it is empty.
        var shape = Assert.Single(DiagramLayout.Build(snap).Shapes, s => s.Kind == ShapeKind.External && s.Label == "vnet-hub-uks");
        Assert.Equal($"not readable: {reason}", shape.Lines[0]);
    }

    [Fact]
    public async Task An_expired_sign_in_still_stops_the_scan_so_it_can_resume()
    {
        var fake = new FakeArm(401, "ExpiredAuthenticationToken");
        using var arm = new ArmClient(new FakeUser(), Sub, inner: fake);
        var stop = await Assert.ThrowsAsync<ScanInterruptedException>(() => new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = Sub, FollowReferences = true }));
        var ex = Assert.IsType<ArmException>(stop.InnerException);
        Assert.True(ex.IsUnauthorized);
        Assert.True(ScanCheckpoint.IsResumable(ex, CancellationToken.None));
    }

    [Fact]
    public void A_token_for_the_wrong_tenant_is_not_a_refused_sign_in()
    {
        var wrong = new ArmException(HttpStatusCode.Unauthorized, "401 InvalidAuthenticationTokenTenant: The access token is from the wrong issuer.", "InvalidAuthenticationTokenTenant");
        Assert.True(wrong.IsWrongTenant);
        Assert.False(wrong.IsUnauthorized);
        Assert.False(ScanCheckpoint.IsResumable(wrong, CancellationToken.None));
        // As the offline script records it when az only gave the message.
        Assert.True(new ArmException(HttpStatusCode.Unauthorized, "401 AzCliError: Unauthorized({\"error\":{\"code\":\"InvalidAuthenticationTokenTenant\"}})", "AzCliError").IsWrongTenant);
        Assert.False(new ArmException(HttpStatusCode.Unauthorized, "401 ExpiredAuthenticationToken: expired", "ExpiredAuthenticationToken").IsWrongTenant);
    }

    [Fact]
    public async Task An_offline_import_with_a_reference_in_another_tenant_imports()
    {
        // Record what a live scan read (the hub answered "wrong tenant", as az rest does), then replay it.
        var fake = new FakeArm(401, "InvalidAuthenticationTokenTenant");
        using (var live = new ArmClient(new FakeUser(), Sub, inner: fake))
            await new DiscoveryService(live).ScanAsync(new ScanOptions { SingleSubscription = Sub, FollowReferences = true });

        using var arm = new ArmClient(new FakeUser(), Sub, inner: new ReplayHandler(fake.Recorded));
        var snap = await new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = Sub, FollowReferences = true });
        Assert.Equal("in another tenant", snap.Inventory.ExternalReferences.Single(e => e.Id == Hub).Reason);
        Assert.Contains(snap.Inventory.RouteTables, r => r.Name == "rt-shared");
        Assert.Contains(snap.Meta.Warnings, w => w.Contains("vnet-hub-uks"));
    }

    [Theory]
    [InlineData("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v", "Microsoft.Network/virtualNetworks/read")]
    [InlineData("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/firewallPolicies/p", "Microsoft.Network/firewallPolicies/read")]
    [InlineData("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/a", "Microsoft.Network/virtualNetworks/subnets/read")]
    [InlineData("/subscriptions/s", "*/read")]
    public void The_warning_names_the_read_action(string id, string action) => Assert.Equal(action, DiscoveryService.ReadActionFor(id));

    [Fact]
    public void The_collect_script_warns_and_carries_on_when_a_reference_is_refused()
    {
        var script = CollectionScript.PowerShell(new() { Subscription = Sub, FollowReferences = true });
        Assert.Contains("function Get-ReferenceProblem", script);
        Assert.Contains("Write-Warning (Get-ReferenceProblem $id $res.Status)", script);
    }

    private sealed class FakeUser : TokenCredential
    {
        private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        private static string Jwt => $"{B64("{\"alg\":\"none\"}")}.{B64("{\"upn\":\"user@contoso.example\",\"scp\":\"user_impersonation\"}")}.sig";
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) => new(Jwt, DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }

    /// <summary>One VNet in the scanned subscription, peered to a hub in another subscription that answers with the given refusal,
    /// and a subnet using a route table in that other subscription that the user can read.</summary>
    private sealed class FakeArm(int hubStatus, string hubCode) : HttpMessageHandler
    {
        public List<RecordedCall> Recorded { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var path = req.RequestUri!.AbsolutePath;
            int status = 200;
            string body = "{}";
            if (path == $"/subscriptions/{Sub}")
                body = $"{{\"subscriptionId\":\"{Sub}\",\"displayName\":\"sub-app-prod\",\"tenantId\":\"t1\"}}";
            else if (path.EndsWith("/providers/Microsoft.Authorization/permissions"))
                body = "{\"value\":[{\"actions\":[\"*/read\"],\"notActions\":[]}]}";
            else if (path.Equals(Hub, StringComparison.OrdinalIgnoreCase))
            {
                status = hubStatus;
                body = $"{{\"error\":{{\"code\":\"{hubCode}\",\"message\":\"Refused {hubCode}.\"}}}}";
            }
            else if (path.Equals(Rt, StringComparison.OrdinalIgnoreCase))
                body = $$$"""{"id":"{{{Rt}}}","name":"rt-shared","type":"Microsoft.Network/routeTables","location":"uksouth","properties":{"routes":[]}}""";
            else if (path.Contains("ResourceGraph"))
            {
                await req.Content!.ReadAsStringAsync(ct);
                body = $$$$"""
                {"data":[{"id":"/subscriptions/{{{{Sub}}}}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-app","name":"vnet-app","type":"microsoft.network/virtualnetworks","location":"uksouth","subscriptionId":"{{{{Sub}}}}",
                  "properties":{"addressSpace":{"addressPrefixes":["10.10.0.0/16"]},
                    "subnets":[{"id":"/subscriptions/{{{{Sub}}}}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-app/subnets/snet-a","name":"snet-a","properties":{"addressPrefix":"10.10.1.0/24","routeTable":{"id":"{{{{Rt}}}}"}}}],
                    "virtualNetworkPeerings":[{"id":"/subscriptions/{{{{Sub}}}}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-app/virtualNetworkPeerings/p","name":"p",
                      "properties":{"peeringState":"Connected","remoteVirtualNetwork":{"id":"{{{{Hub}}}}"},"remoteAddressSpace":{"addressPrefixes":["10.0.0.0/16"]}}}]}}]}
                """;
            }
            lock (Recorded) Recorded.Add(new RecordedCall { Method = req.Method.Method, Path = req.RequestUri.PathAndQuery, Status = status, Body = body });
            return new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }
    }
}
