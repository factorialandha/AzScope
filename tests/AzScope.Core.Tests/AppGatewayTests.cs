using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Layout;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class AppGatewayTests
{
    static readonly string Agw = $"{SampleEstate.AppVnet.Replace("/virtualNetworks/vnet-app-prod", "")}/applicationGateways/agw-web";
    static readonly string AgwSubnet = $"{SampleEstate.AppVnet}/subnets/snet-web";

    const string Row = """
    {
      "id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/applicationGateways/agw1", "name": "agw1",
      "type": "microsoft.network/applicationgateways", "location": "uksouth",
      "properties": {
        "sku": { "name": "WAF_v2", "tier": "WAF_v2" },
        "gatewayIPConfigurations": [ { "properties": { "subnet": { "id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v/subnets/snet-agw" } } } ],
        "frontendIPConfigurations": [
          { "properties": { "publicIPAddress": { "id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/publicIPAddresses/pip-agw" } } },
          { "properties": { "privateIPAddress": "10.0.5.10" } }
        ],
        "backendAddressPools": [
          { "properties": { "backendAddresses": [ { "ipAddress": "10.10.1.4" }, { "fqdn": "app.azurewebsites.net" } ],
                            "backendIPConfigurations": [ { "id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/ipconfig1" } ] } }
        ],
        "httpListeners": [ {}, {} ],
        "webApplicationFirewallConfiguration": { "enabled": true, "firewallMode": "Detection" }
      }
    }
    """;

    [Fact]
    public void Maps_frontends_backends_and_waf()
    {
        using var doc = JsonDocument.Parse(Row);
        var a = Mappers.AppGateway(doc.RootElement);
        Assert.Equal("WAF_v2", a.Sku);
        Assert.EndsWith("snet-agw", a.SubnetId);
        Assert.Single(a.PublicIpIds);
        Assert.Equal(["10.0.5.10"], a.PrivateIpAddresses);
        Assert.Equal(["/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/nic1"], a.BackendNicIds);
        Assert.Equal(["10.10.1.4", "app.azurewebsites.net"], a.BackendAddresses);
        Assert.Equal(2, a.ListenerCount);
        Assert.True(a.HasWaf);
        Assert.Equal("Detection", a.WafMode);
    }

    static Snapshot WithGateway(bool waf)
    {
        var snap = SampleEstate.Create(analyze: false);
        var pip = $"{Agw}-pip";
        snap.Inventory.PublicIps.Add(new() { Id = pip, Name = "pip-agw-web", IpAddress = "20.68.20.1" });
        snap.Inventory.ApplicationGateways.Add(new()
        {
            Id = Agw, Name = "agw-web", Sku = waf ? "WAF_v2" : "Standard_v2",
            SubnetId = AgwSubnet, PublicIpIds = [pip], ListenerCount = 1,
            BackendAddresses = ["10.10.2.5"],                       // an IP in snet-api
            BackendNicIds = snap.Inventory.NetworkInterfaces.Where(n => n.Name == "vm-web-01-nic").Select(n => n.Id).ToList(),
            FirewallPolicyId = waf ? $"{Agw}-wafpolicy" : null,
        });
        Analyzer.Analyze(snap);
        return snap;
    }

    [Fact]
    public void Gateway_is_drawn_with_inbound_and_backend_connectors()
    {
        var d = DiagramLayout.Build(WithGateway(waf: true));
        var shape = Assert.Single(d.Shapes, s => s.Kind == ShapeKind.AppGateway);
        Assert.Equal("snet-web", d.Find(shape.ParentId!)!.Label);
        Assert.Contains("public 20.68.20.1", shape.Lines[1]);
        Assert.False(shape.Warning);

        var inbound = Assert.Single(d.Connectors, c => c.ToId == shape.Id);
        Assert.Equal(PathClassifier.InternetNode, inbound.FromId);
        Assert.Equal("inbound · 1 listener", inbound.Label);

        var backends = d.Connectors.Where(c => c.FromId == shape.Id).Select(c => d.Find(c.ToId)!.Label).Order().ToList();
        Assert.Equal(["snet-api", "snet-web"], backends);
    }

    [Fact]
    public void Public_gateway_without_waf_is_a_finding_and_a_warning()
    {
        var snap = WithGateway(waf: false);
        Assert.Contains(snap.Findings, f => f.Code == "APPGW-NO-WAF" && f.ResourceId == Agw);
        Assert.True(DiagramLayout.Build(snap).Shapes.Single(s => s.Kind == ShapeKind.AppGateway).Warning);
        Assert.DoesNotContain(WithGateway(waf: true).Findings, f => f.Code.StartsWith("APPGW"));
    }

    [Fact]
    public void Discovery_asks_resource_graph_for_application_gateways() =>
        Assert.Contains("applicationgateways", typeof(DiscoveryService).GetField("Types", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!
            .GetValue(null) is string[] t ? string.Join(",", t) : "");
}
