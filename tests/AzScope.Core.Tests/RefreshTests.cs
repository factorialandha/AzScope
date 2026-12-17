using System.Net;
using System.Text;
using Azure.Core;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class RefreshTests
{
    static readonly string Web = $"{SampleEstate.AppVnet}/subnets/snet-web";

    [Fact]
    public void A_subnet_refresh_covers_its_vnet_nsg_and_route_table()
    {
        var inv = SampleEstate.Create(analyze: false).Inventory;
        var ids = DiscoveryService.ResourcesForSubnet(inv, Web);
        Assert.Equal(SampleEstate.AppVnet, ids[0]);
        Assert.Contains(ids, x => x.EndsWith("/networkSecurityGroups/nsg-web"));
        Assert.Contains(ids, x => x.Contains("/routeTables/"));
    }

    [Fact]
    public async Task Refresh_replaces_a_changed_nsg_and_removes_a_deleted_route_table()
    {
        var snap = SampleEstate.Create();
        var nsg = snap.Inventory.NetworkSecurityGroups.Single(n => n.Name == "nsg-web").Id;
        var rt = snap.Inventory.VirtualNetworks.SelectMany(v => v.Subnets).Single(s => s.Id == Web).RouteTableId!;
        var fake = new Arm(nsg, rt);
        using var arm = new ArmClient(new User(), null, inner: fake);

        var notes = await new DiscoveryService(arm).RefreshAsync(snap, [nsg, rt]);

        var fresh = snap.Inventory.NetworkSecurityGroups.Single(n => n.Id == nsg);
        Assert.Equal(["deny-all-in"], fresh.Rules.Select(r => r.Name));
        Assert.DoesNotContain(snap.Inventory.RouteTables, r => r.Id == rt);
        Assert.True(snap.Meta.Refreshed.ContainsKey(nsg));
        Assert.Contains(notes, n => n.Contains("no longer exists"));
        Assert.All(fake.Methods, m => Assert.Equal("GET", m));
        Assert.NotEmpty(snap.Paths); // analysed again
    }

    [Fact]
    public async Task Single_subscription_refresh_never_leaves_the_scanned_subscription()
    {
        var snap = SampleEstate.Create();
        var nsg = snap.Inventory.NetworkSecurityGroups.Single(n => n.Name == "nsg-web").Id;
        var scanned = ResourceIds.SubscriptionOf(nsg);
        const string other = "99999999-9999-4999-8999-999999999999";
        var foreign = $"/subscriptions/{other}/resourceGroups/rg-hub/providers/Microsoft.Network/routeTables/rt-shared";
        var fake = new Arm(nsg, "/none");
        using var arm = new ArmClient(new User(), scanned, inner: fake);

        var notes = await new DiscoveryService(arm).RefreshAsync(snap, [nsg, foreign]);

        Assert.Single(fake.Paths);
        Assert.All(fake.Paths, p => Assert.StartsWith($"/subscriptions/{scanned}/", p, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(notes, n => n.StartsWith("rt-shared: outside this scan's single subscription"));
        Assert.False(snap.Meta.Refreshed.ContainsKey(foreign));
    }

    private sealed class User : TokenCredential
    {
        private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        private static string Jwt => $"{B64("{\"alg\":\"none\"}")}.{B64("{\"upn\":\"user@contoso.example\",\"scp\":\"user_impersonation\"}")}.sig";
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) => new(Jwt, DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }

    private sealed class Arm(string nsgId, string rtId) : HttpMessageHandler
    {
        public List<string> Methods { get; } = [];
        public List<string> Paths { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            Methods.Add(req.Method.Method);
            var path = req.RequestUri!.AbsolutePath;
            Paths.Add(path);
            if (path.Equals(rtId, StringComparison.OrdinalIgnoreCase))
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("{\"error\":{\"code\":\"ResourceNotFound\",\"message\":\"gone\"}}") });
            var body = $$$"""
            {"id":"{{{nsgId}}}","name":"nsg-web","type":"Microsoft.Network/networkSecurityGroups","location":"uksouth",
             "properties":{"securityRules":[{"name":"deny-all-in","properties":{"priority":100,"direction":"Inbound","access":"Deny","protocol":"*",
               "sourceAddressPrefix":"*","destinationAddressPrefix":"*","sourcePortRange":"*","destinationPortRange":"*"}}]}}
            """;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }
}
