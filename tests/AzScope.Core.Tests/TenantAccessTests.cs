using System.Net;
using System.Text;
using Azure.Core;
using AzScope.Core.Auth;
using AzScope.Core.Discovery;
using AzScope.Core.Layout;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class TenantAccessTests
{
    const string Sub = "33333333-3333-4333-8333-333333333333";
    const string Msp = "aaaaaaaa-0000-4000-8000-000000000001", Customer = "bbbbbbbb-0000-4000-8000-000000000002";

    static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    static string Jwt(string claims) => $"{B64("{\"alg\":\"none\"}")}.{B64(claims)}.sig";

    [Fact]
    public void Guest_tokens_are_told_apart_by_their_idp_claim()
    {
        Assert.Equal((Customer, false), DelegatedCredential.TenantFromToken(Jwt($"{{\"tid\":\"{Customer}\",\"scp\":\"x\"}}")));
        Assert.Equal((Customer, true), DelegatedCredential.TenantFromToken(Jwt($"{{\"tid\":\"{Customer}\",\"idp\":\"https://sts.windows.net/{Msp}/\",\"scp\":\"x\"}}")));
        Assert.Equal((Customer, true), DelegatedCredential.TenantFromToken(Jwt($"{{\"tid\":\"{Customer}\",\"idp\":\"live.com\",\"scp\":\"x\"}}")));
    }

    [Fact]
    public async Task A_subscription_read_through_a_delegation_is_lighthouse_and_uses_the_managing_tenant()
    {
        var fake = new Arm();
        using var arm = new ArmClient(new User(Msp), Sub, inner: fake);
        var snap = await new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = Sub });
        var s = Assert.Single(snap.Inventory.Subscriptions);
        Assert.Equal(SubscriptionAccess.Lighthouse, s.Access);
        Assert.Equal(Customer, s.TenantId);
        Assert.Equal(Msp, s.AccessTenantId);
        Assert.DoesNotContain(fake.TenantsAsked, t => t == Customer); // never asks for a token in the customer's tenant

        var d = DiagramLayout.Build(snap);
        Assert.Contains(d.Shapes, x => x.Kind == ShapeKind.Subscription && x.Label == "sub-customer · via Lighthouse" && x.Data["ManagingTenantId"] == Msp);
    }

    [Fact]
    public void Lighthouse_listing_is_recognised_and_direct_access_wins()
    {
        Assert.True(new SubscriptionChoice(Sub, "x", Customer, "Enabled", Msp).IsLighthouse);
        Assert.False(new SubscriptionChoice(Sub, "x", Customer, "Enabled", Customer).IsLighthouse);
    }

    [Fact]
    public void Old_snapshots_without_access_read_as_home()
    {
        var snap = Snapshot.FromJson(SampleEstate.Create().ToJson().Replace("\"access\": \"home\",", ""));
        Assert.All(snap.Inventory.Subscriptions, s => Assert.Equal(SubscriptionAccess.Home, s.Access));
    }

    private sealed class User(string homeTenant) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) =>
            new(Jwt($"{{\"tid\":\"{r.TenantId ?? homeTenant}\",\"upn\":\"admin@msp.example\",\"scp\":\"user_impersonation\"}}"), DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }

    private sealed class Arm : HttpMessageHandler
    {
        public List<string> TenantsAsked { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var tok = req.Headers.Authorization!.Parameter!;
            lock (TenantsAsked) TenantsAsked.Add(DelegatedCredential.TenantFromToken(tok).TenantId ?? "");
            var path = req.RequestUri!.AbsolutePath;
            var body = path == $"/subscriptions/{Sub}"
                ? $"{{\"subscriptionId\":\"{Sub}\",\"displayName\":\"sub-customer\",\"tenantId\":\"{Customer}\",\"managedByTenants\":[{{\"tenantId\":\"{Msp}\"}}]}}"
                : path.EndsWith("/permissions") ? "{\"value\":[{\"actions\":[\"*/read\"],\"notActions\":[]}]}"
                : path.Contains("ResourceGraph") ? $"{{\"data\":[{{\"id\":\"/subscriptions/{Sub}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v\",\"name\":\"v\",\"type\":\"microsoft.network/virtualnetworks\",\"properties\":{{\"addressSpace\":{{\"addressPrefixes\":[\"10.1.0.0/16\"]}},\"subnets\":[]}}}}]}}"
                : "{}";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }
}
