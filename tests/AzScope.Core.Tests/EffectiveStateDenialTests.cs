using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Azure.Core;
using AzScope.Core.Discovery;

namespace AzScope.Core.Tests;

/// <summary>A role that grants effective routes but not effective NSG rules must still get routes and BGP.</summary>
public class EffectiveStateDenialTests
{
    private const string Sub = "33333333-3333-4333-8333-333333333333";
    private const string Rg = $"/subscriptions/{Sub}/resourceGroups/rg/providers/Microsoft.Network";

    [Fact]
    public async Task Nsg_403_does_not_stop_effective_routes_or_bgp()
    {
        var fake = new Fake(nsgStatus: HttpStatusCode.Forbidden);
        using var arm = new ArmClient(new UserCredential(), Sub, inner: fake);
        var snap = await new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = Sub, IncludeEffectiveState = true });

        var nics = new[] { $"{Rg}/networkInterfaces/nic-a", $"{Rg}/networkInterfaces/nic-b", $"{Rg}/networkInterfaces/nic-c" };
        foreach (var nic in nics) Assert.True(snap.Inventory.EffectiveRoutes.ContainsKey(nic), nic);
        Assert.Empty(snap.Inventory.EffectiveNsgs);
        Assert.Contains(fake.Requests, r => r.Contains("/getLearnedRoutes"));
        Assert.True(snap.Inventory.LearnedRoutes.ContainsKey($"{Rg}/virtualNetworkGateways/vgw"));
        Assert.Contains(snap.Meta.Warnings, w => w.StartsWith("Effective NSG rules were denied") && w.Contains("computed, not verified"));
        Assert.DoesNotContain(snap.Meta.Warnings, w => w.StartsWith("Effective state was denied"));
    }

    [Fact]
    public async Task Route_403_still_reads_effective_nsg_rules()
    {
        var fake = new Fake(routeStatus: HttpStatusCode.Forbidden);
        using var arm = new ArmClient(new UserCredential(), Sub, inner: fake);
        var snap = await new DiscoveryService(arm).ScanAsync(new ScanOptions { SingleSubscription = Sub, IncludeEffectiveState = true });

        Assert.Empty(snap.Inventory.EffectiveRoutes);
        Assert.Equal(3, snap.Inventory.EffectiveNsgs.Count);
        Assert.Contains(snap.Meta.Warnings, w => w.StartsWith("Effective state was denied"));
    }

    private sealed class UserCredential : TokenCredential
    {
        private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        private static readonly string Jwt = $"{B64("{\"alg\":\"none\"}")}.{B64("{\"upn\":\"user@contoso.example\",\"scp\":\"user_impersonation\"}")}.sig";
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) => new(Jwt, DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }

    private sealed class Fake(HttpStatusCode routeStatus = HttpStatusCode.OK, HttpStatusCode nsgStatus = HttpStatusCode.OK) : HttpMessageHandler
    {
        public ConcurrentQueue<string> Requests { get; } = new();

        private static string Nic(string name, string subnet) => $$$$"""
            {"id":"{{{{Rg}}}}/networkInterfaces/{{{{name}}}}","name":"{{{{name}}}}","type":"microsoft.network/networkinterfaces","location":"uksouth","subscriptionId":"{{{{Sub}}}}",
             "properties":{"virtualMachine":{"id":"/subscriptions/{{{{Sub}}}}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-{{{{name}}}}"},
               "ipConfigurations":[{"properties":{"privateIPAddress":"10.20.0.4","subnet":{"id":"{{{{Rg}}}}/virtualNetworks/vnet/subnets/{{{{subnet}}}}"}}}]}}
            """;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var path = req.RequestUri!.AbsolutePath;
            Requests.Enqueue($"{req.Method} {path}");
            var status = HttpStatusCode.OK;
            string body = "{}";
            if (path == $"/subscriptions/{Sub}")
                body = $"{{\"subscriptionId\":\"{Sub}\",\"displayName\":\"sub-test\",\"tenantId\":\"t1\"}}";
            else if (path.EndsWith("/providers/Microsoft.Authorization/permissions"))
                body = "{\"value\":[{\"actions\":[\"*/read\",\"Microsoft.Network/networkInterfaces/effectiveRouteTable/action\",\"Microsoft.Network/virtualNetworkGateways/getLearnedRoutes/action\"],\"notActions\":[]}]}";
            else if (path.Contains("ResourceGraph"))
                body = $$$$"""
                {"data":[
                  {"id":"{{{{Rg}}}}/virtualNetworks/vnet","name":"vnet","type":"microsoft.network/virtualnetworks","location":"uksouth","subscriptionId":"{{{{Sub}}}}",
                   "properties":{"addressSpace":{"addressPrefixes":["10.20.0.0/16"]},"subnets":[
                     {"id":"{{{{Rg}}}}/virtualNetworks/vnet/subnets/GatewaySubnet","name":"GatewaySubnet","properties":{"addressPrefix":"10.20.255.0/27"}},
                     {"id":"{{{{Rg}}}}/virtualNetworks/vnet/subnets/a","name":"a","properties":{"addressPrefix":"10.20.1.0/24"}},
                     {"id":"{{{{Rg}}}}/virtualNetworks/vnet/subnets/b","name":"b","properties":{"addressPrefix":"10.20.2.0/24"}},
                     {"id":"{{{{Rg}}}}/virtualNetworks/vnet/subnets/c","name":"c","properties":{"addressPrefix":"10.20.3.0/24"}}]}},
                  {"id":"{{{{Rg}}}}/virtualNetworkGateways/vgw","name":"vgw","type":"microsoft.network/virtualnetworkgateways","location":"uksouth","subscriptionId":"{{{{Sub}}}}",
                   "properties":{"gatewayType":"Vpn","vpnType":"RouteBased","enableBgp":true,"bgpSettings":{"asn":65515},"sku":{"name":"VpnGw1"},
                     "ipConfigurations":[{"properties":{"subnet":{"id":"{{{{Rg}}}}/virtualNetworks/vnet/subnets/GatewaySubnet"}}}]}},
                  {{{{Nic("nic-a", "a")}}}}, {{{{Nic("nic-b", "b")}}}}, {{{{Nic("nic-c", "c")}}}}
                ]}
                """;
            else if (path.EndsWith("/effectiveRouteTable"))
            {
                status = routeStatus;
                body = status == HttpStatusCode.OK
                    ? "{\"value\":[{\"source\":\"Default\",\"state\":\"Active\",\"addressPrefix\":[\"0.0.0.0/0\"],\"nextHopType\":\"Internet\",\"nextHopIpAddress\":[]}]}"
                    : "{\"error\":{\"code\":\"AuthorizationFailed\",\"message\":\"denied\"}}";
            }
            else if (path.EndsWith("/effectiveNetworkSecurityGroups"))
            {
                status = nsgStatus;
                body = status == HttpStatusCode.OK ? "{\"value\":[]}" : "{\"error\":{\"code\":\"AuthorizationFailed\",\"message\":\"denied\"}}";
            }
            else if (path.EndsWith("/getLearnedRoutes"))
                body = "{\"value\":[{\"network\":\"192.168.0.0/16\",\"nextHop\":\"10.20.255.4\",\"origin\":\"EBgp\"}]}";
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }
}
