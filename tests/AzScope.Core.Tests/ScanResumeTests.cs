using System.Net;
using System.Text;
using Azure.Core;
using AzScope.Core.Discovery;
using Xunit;

namespace AzScope.Core.Tests;

public class ScanResumeTests
{
    private const string Sub = "22222222-2222-4222-8222-222222222222";

    [Fact]
    public async Task Expired_sign_in_mid_scan_resumes_without_reading_again()
    {
        var opts = new ScanOptions { SingleSubscription = Sub };

        // First attempt: the token is refused when Resource Graph is read.
        var first = new Arm(graphStatus: HttpStatusCode.Unauthorized);
        ScanInterruptedException stopped;
        using (var arm = new ArmClient(new User(), Sub, inner: first))
            stopped = await Assert.ThrowsAsync<ScanInterruptedException>(() => new DiscoveryService(arm).ScanAsync(opts));
        Assert.Contains("1 of 1 subscriptions checked", stopped.Checkpoint.Describe());
        Assert.Contains(first.Requests, r => r.Contains("/permissions"));

        // The checkpoint survives a round trip to disk.
        var cp = ScanCheckpoint.FromJson(stopped.Checkpoint.ToJson());

        // After signing in again: coverage is not checked again, and the scan finishes.
        var second = new Arm(graphStatus: HttpStatusCode.OK);
        using (var arm = new ArmClient(new User(), Sub, inner: second))
        {
            var snap = await new DiscoveryService(arm).ScanAsync(opts, resume: cp);
            Assert.Single(snap.Inventory.VirtualNetworks);
            Assert.Contains(snap.Meta.Warnings, w => w.Contains("resumed"));
        }
        Assert.DoesNotContain(second.Requests, r => r.Contains("/permissions") || r.EndsWith($"/subscriptions/{Sub}?api-version=2022-12-01"));
        Assert.Single(second.Requests, r => r.Contains("ResourceGraph"));
    }

    [Fact]
    public async Task A_checkpoint_for_other_options_is_refused()
    {
        using var arm = new ArmClient(new User(), Sub, inner: new Arm(HttpStatusCode.OK));
        var cp = new ScanCheckpoint { OptionsKey = ScanCheckpoint.KeyFor(new ScanOptions { SingleSubscription = Sub, IncludeEffectiveState = true }) };
        await Assert.ThrowsAsync<ArgumentException>(() => new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = Sub }, resume: cp));
    }

    [Fact]
    public async Task A_checkpoint_for_another_subscription_is_refused_before_any_call()
    {
        const string other = "44444444-4444-4444-8444-444444444444";
        var fake = new Arm(HttpStatusCode.OK);
        using var arm = new ArmClient(new User(), other, inner: fake);
        var cp = new ScanCheckpoint { OptionsKey = ScanCheckpoint.KeyFor(new ScanOptions { SingleSubscription = Sub }) };
        var ex = await Assert.ThrowsAsync<ArgumentException>(() => new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = other }, resume: cp));
        Assert.Contains($"subscription: checkpoint has {Sub}, this scan has {other}", ex.Message);
        Assert.Empty(fake.Requests);
    }

    [Fact]
    public async Task A_forbidden_read_is_not_treated_as_a_sign_in_problem()
    {
        using var arm = new ArmClient(new User(), Sub, inner: new Arm(HttpStatusCode.Forbidden));
        var ex = await Assert.ThrowsAnyAsync<Exception>(() => new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = Sub }));
        Assert.IsNotType<ScanInterruptedException>(ex);
    }

    private sealed class User : TokenCredential
    {
        private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        private static string Jwt => $"{B64("{\"alg\":\"none\"}")}.{B64("{\"upn\":\"user@contoso.example\",\"scp\":\"user_impersonation\"}")}.sig";
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) => new(Jwt, DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }

    private sealed class Arm(HttpStatusCode graphStatus) : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var path = req.RequestUri!.AbsolutePath;
            lock (Requests) Requests.Add($"{req.Method} {req.RequestUri.PathAndQuery}");
            string body = "{}";
            var status = HttpStatusCode.OK;
            if (path == $"/subscriptions/{Sub}")
                body = $"{{\"subscriptionId\":\"{Sub}\",\"displayName\":\"sub-app-prod\",\"tenantId\":\"t1\"}}";
            else if (path.EndsWith("/providers/Microsoft.Authorization/permissions"))
                body = "{\"value\":[{\"actions\":[\"*/read\"],\"notActions\":[]}]}";
            else if (path.Contains("ResourceGraph"))
            {
                status = graphStatus;
                body = status != HttpStatusCode.OK ? "{\"error\":{\"code\":\"ExpiredAuthenticationToken\",\"message\":\"The access token expiry has passed.\"}}" : $$$"""
                {"data":[{"id":"/subscriptions/{{{Sub}}}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-app","name":"vnet-app","type":"microsoft.network/virtualnetworks","location":"uksouth",
                  "properties":{"addressSpace":{"addressPrefixes":["10.10.0.0/16"]},"subnets":[]}}]}
                """;
            }
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }
}
