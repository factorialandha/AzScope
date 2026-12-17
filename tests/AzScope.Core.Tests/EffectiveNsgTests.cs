using System.Text.Json;
using AzScope.Core.Discovery;
using Xunit;

namespace AzScope.Core.Tests;

public class EffectiveNsgTests
{
    const string Response = """
    {
      "value": [
        {
          "networkSecurityGroup": { "id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkSecurityGroups/nsg-web" },
          "association": { "subnet": { "id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v/subnets/snet-web" } },
          "effectiveSecurityRules": [
            { "name": "securityRules/allow-ssh", "protocol": "Tcp", "sourcePortRange": "0-65535", "destinationPortRange": "22-22",
              "sourceAddressPrefix": "0.0.0.0/0", "destinationAddressPrefix": "0.0.0.0/0", "access": "Allow", "priority": 300, "direction": "Inbound" },
            { "name": "defaultSecurityRules/AllowInternetOutBound", "protocol": "All", "sourcePortRange": "0-65535", "destinationPortRange": "0-65535",
              "sourceAddressPrefix": "0.0.0.0/0", "destinationAddressPrefixes": ["1.0.0.0/8", "2.0.0.0/7"], "destinationAddressPrefix": "Internet",
              "access": "Allow", "priority": 65001, "direction": "Outbound" }
          ]
        },
        {
          "networkSecurityGroup": { "id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkSecurityGroups/nsg-nic" },
          "association": { "networkInterface": { "id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/nic1" } },
          "effectiveSecurityRules": []
        }
      ]
    }
    """;

    [Fact]
    public void Maps_subnet_and_nic_groups_with_expanded_rules()
    {
        using var doc = JsonDocument.Parse(Response);
        var groups = Mappers.EffectiveNsgs(doc.RootElement);

        Assert.Equal(2, groups.Count);
        Assert.EndsWith("nsg-web", groups[0].NsgId);
        Assert.EndsWith("snet-web", groups[0].AssociatedSubnetId);
        Assert.Null(groups[0].AssociatedNicId);
        Assert.EndsWith("nic1", groups[1].AssociatedNicId);

        var ssh = groups[0].Rules[0];
        Assert.Equal("allow-ssh", ssh.Name);
        Assert.False(ssh.IsDefault);
        Assert.Equal(["*"], ssh.SourcePortRanges);
        Assert.Equal(["22-22"], ssh.DestinationPortRanges);
        Assert.Equal(300, ssh.Priority);

        var outbound = groups[0].Rules[1];
        Assert.True(outbound.IsDefault);
        Assert.Equal("AllowInternetOutBound", outbound.Name);
        Assert.Equal("*", outbound.Protocol);
        Assert.Equal(["1.0.0.0/8", "2.0.0.0/7"], outbound.DestinationAddressPrefixes);
    }

    [Fact]
    public void Sample_estate_has_effective_rules_for_the_web_nic()
    {
        var snap = AzScope.Core.Sample.SampleEstate.Create(analyze: false);
        var (nic, groups) = Assert.Single(snap.Inventory.EffectiveNsgs);
        Assert.EndsWith("vm-web-01-nic", nic);
        Assert.Contains(groups[0].Rules, r => r.IsDefault && r.Name == "DenyAllInBound");
    }
}
