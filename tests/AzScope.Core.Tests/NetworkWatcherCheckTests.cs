using System.Net;
using System.Text;
using Azure.Core;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using Xunit;

namespace AzScope.Core.Tests;

public class NetworkWatcherCheckTests
{
    private const string Sub = "22222222-2222-4222-8222-222222222222";
    private const string Watcher = $"/subscriptions/{Sub}/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/NetworkWatcher_uksouth";

    private static NetworkInterface Nic(string location = "uksouth", bool vm = true) => new()
    {
        Id = $"/subscriptions/{Sub}/resourceGroups/rg-app/providers/Microsoft.Network/networkInterfaces/vm-web-1-nic",
        Name = "vm-web-1-nic", Location = location,
        VirtualMachineId = vm ? $"/subscriptions/{Sub}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-web-1" : null,
    };

    [Fact]
    public async Task Next_hop_and_flow_verify_are_asked_of_the_watcher_in_the_nic_region()
    {
        var fake = new Arm();
        using var arm = new ArmClient(new User(), Sub, inner: fake);
        var r = await new NetworkWatcherCheck(arm).RunAsync(Nic(), "10.1.0.4", "8.8.8.8", "TCP", 443);

        Assert.Equal("VirtualAppliance", r.NextHopType);
        Assert.Equal("Deny", r.Access);
        Assert.Contains("next hop VirtualAppliance 10.0.1.4 (route table rt-app)", r.Text);
        Assert.Contains("the VM's outbound rules deny it by securityRules/deny-internet", r.Text);
        Assert.Contains(fake.Requests, q => q.StartsWith($"POST {Watcher}/nextHop"));
        Assert.Contains(fake.Requests, q => q.StartsWith($"POST {Watcher}/ipFlowVerify"));
        Assert.Contains("\"remotePort\":\"443\"", fake.Bodies.Single(b => b.Contains("remotePort")));
        Assert.All(fake.Requests, q => Assert.True(q.StartsWith("GET") || q.StartsWith("POST")));
    }

    [Fact]
    public async Task Icmp_is_only_checked_for_next_hop()
    {
        var fake = new Arm();
        using var arm = new ArmClient(new User(), Sub, inner: fake);
        var r = await new NetworkWatcherCheck(arm).RunAsync(Nic(), "10.1.0.4", "8.8.8.8", "ICMP", 0);
        Assert.Null(r.Access);
        Assert.Contains("only checks TCP and UDP", r.Text);
        Assert.DoesNotContain(fake.Requests, q => q.Contains("ipFlowVerify"));
    }

    [Fact]
    public async Task No_watcher_in_the_region_is_said_plainly()
    {
        var fake = new Arm();
        using var arm = new ArmClient(new User(), Sub, inner: fake);
        var r = await new NetworkWatcherCheck(arm).RunAsync(Nic("westeurope"), "10.1.0.4", "8.8.8.8", "TCP", 443);
        Assert.Contains("no Network Watcher in westeurope", r.Text);
        Assert.DoesNotContain(fake.Requests, q => q.StartsWith("POST"));
    }

    [Fact]
    public async Task A_missing_permission_names_the_action_and_role()
    {
        var fake = new Arm(forbidden: true);
        using var arm = new ArmClient(new User(), Sub, inner: fake);
        var r = await new NetworkWatcherCheck(arm).RunAsync(Nic(), "10.1.0.4", "8.8.8.8", "TCP", 443);
        Assert.Contains("networkWatchers/nextHop/action", r.Text);
        Assert.Contains("networkWatchers/ipFlowVerify/action", r.Text);
    }

    [Fact]
    public async Task A_nic_without_a_vm_is_not_asked()
    {
        var fake = new Arm();
        using var arm = new ArmClient(new User(), Sub, inner: fake);
        var r = await new NetworkWatcherCheck(arm).RunAsync(Nic(vm: false), "10.1.0.4", "8.8.8.8", "TCP", 443);
        Assert.Contains("isn't attached to a VM", r.Text);
        Assert.Empty(fake.Requests);
    }

    private sealed class User : TokenCredential
    {
        private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        private static string Jwt => $"{B64("{\"alg\":\"none\"}")}.{B64("{\"upn\":\"user@contoso.example\",\"scp\":\"user_impersonation\"}")}.sig";
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) => new(Jwt, DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }

    private sealed class Arm(bool forbidden = false) : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        public List<string> Bodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var path = req.RequestUri!.AbsolutePath;
            lock (Requests) Requests.Add($"{req.Method} {req.RequestUri.PathAndQuery}");
            if (req.Content is not null) { var b = await req.Content.ReadAsStringAsync(ct); lock (Bodies) Bodies.Add(b); }
            var status = HttpStatusCode.OK;
            var body = "{}";
            if (path.EndsWith("/networkWatchers"))
                body = $$"""{"value":[{"id":"{{Watcher}}","name":"NetworkWatcher_uksouth","location":"uksouth"}]}""";
            else if (forbidden)
            {
                status = HttpStatusCode.Forbidden;
                body = """{"error":{"code":"AuthorizationFailed","message":"no"}}""";
            }
            else if (path.EndsWith("/nextHop"))
                body = $$"""{"nextHopType":"VirtualAppliance","nextHopIpAddress":"10.0.1.4","routeTableId":"/subscriptions/{{Sub}}/resourceGroups/rg-app/providers/Microsoft.Network/routeTables/rt-app"}""";
            else if (path.EndsWith("/ipFlowVerify"))
                body = """{"access":"Deny","ruleName":"securityRules/deny-internet"}""";
            return new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }
    }

    [Fact]
    public void A_typed_source_ip_not_on_a_vm_nic_is_replaced_by_the_nics_own_ip()
    {
        var a = new NetworkInterface { Id = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic-a", Name = "nic-a",
            VirtualMachineId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-a", PrivateIpAddress = "10.0.1.4", PrivateIpAddresses = ["10.0.1.4"] };
        var b = new NetworkInterface { Id = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic-b", Name = "nic-b",
            VirtualMachineId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-b", PrivateIpAddress = "10.0.1.5", PrivateIpAddresses = ["10.0.1.5"] };

        var (nic, ip, note) = NetworkWatcherCheck.PickSource([b, a], "10.0.1.5");
        Assert.Equal(("nic-b", "10.0.1.5", (string?)null), (nic!.Name, ip, note));

        (nic, ip, note) = NetworkWatcherCheck.PickSource([b, a], "10.0.1.99");
        Assert.Equal(("nic-a", "10.0.1.4"), (nic!.Name, ip));
        Assert.Equal("10.0.1.99 isn't on a VM in the source subnet, so Azure was asked from nic-a (10.0.1.4) instead.", note);

        (nic, ip, note) = NetworkWatcherCheck.PickSource([b, a], null);
        Assert.Equal(("nic-a", "10.0.1.4", (string?)null), (nic!.Name, ip, note));
        Assert.Null(NetworkWatcherCheck.PickSource([], "10.0.1.4").Nic);
    }
}
