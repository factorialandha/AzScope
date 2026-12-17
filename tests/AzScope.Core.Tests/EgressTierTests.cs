using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>Second-stage egress: NAT gateway, instance public IP, load balancer outbound, default outbound, private subnets.</summary>
public class EgressTierTests
{
    private static (Snapshot Snap, Subnet Subnet) Dev(Action<Inventory, Subnet> change)
    {
        var snap = SampleEstate.Create();
        var sn = snap.Inventory.VirtualNetworks.SelectMany(v => v.Subnets).Single(s => s.Name == "snet-dev");
        change(snap.Inventory, sn);
        Analyzer.Analyze(snap);
        return (snap, sn);
    }

    private static NetworkInterface Nic(Inventory inv, Subnet sn, string name, string ip, string? pip = null)
    {
        var nic = new NetworkInterface
        {
            Name = name, SubnetId = sn.Id, PrivateIpAddress = ip, PrivateIpAddresses = [ip],
        };
        nic.Id = $"/subscriptions/{sn.SubscriptionId}/resourceGroups/{sn.ResourceGroup}/providers/Microsoft.Network/networkInterfaces/{name}";
        if (pip is not null)
        {
            var id = $"/subscriptions/{sn.SubscriptionId}/resourceGroups/{sn.ResourceGroup}/providers/Microsoft.Network/publicIPAddresses/{pip}";
            inv.PublicIps.Add(new PublicIpAddress { Id = id, Name = pip, IpAddress = "20.0.0.1", Sku = "Standard", AttachedToId = nic.Id });
            nic.PublicIpIds.Add(id);
        }
        inv.NetworkInterfaces.Add(nic);
        return nic;
    }

    private static SubnetPaths PathOf(Snapshot s, Subnet sn) => s.Paths.Single(p => p.SubnetId == sn.Id);

    [Fact]
    public void Every_nic_with_a_public_ip_is_instance_public_ip_and_bypasses_the_firewall()
    {
        var (snap, sn) = Dev((inv, sn) => Nic(inv, sn, "vm-dev-nic", "10.30.1.4", "pip-vm-dev"));
        var p = PathOf(snap, sn);
        Assert.Equal(InternetEgress.InstancePublicIp, p.Internet);
        Assert.Contains("pip-vm-dev", p.InternetPath.Summary);
        Assert.Equal("Bypass", p.PolicyCheck);
        Assert.Contains(snap.Findings, f => f.Code == "EGRESS-BYPASS" && f.ResourceId == sn.Id);
        Assert.DoesNotContain(snap.Findings, f => f.Code == "DEFAULT-OUTBOUND" && f.ResourceId == sn.Id);
    }

    [Fact]
    public void Private_subnet_without_nat_has_no_outbound_and_a_finding()
    {
        var (snap, sn) = Dev((inv, sn) => { sn.DefaultOutboundAccess = false; Nic(inv, sn, "vm-dev-nic", "10.30.1.4"); });
        var p = PathOf(snap, sn);
        Assert.Equal(InternetEgress.NoOutbound, p.Internet);
        Assert.Null(p.InternetPath.TargetNodeId);
        Assert.DoesNotContain(p.InternetPath.Hops, h => h.NodeId == PathClassifier.InternetNode);
        Assert.Contains(snap.Findings, f => f.Code == "NO-OUTBOUND" && f.ResourceId == sn.Id);
        Assert.DoesNotContain(snap.Findings, f => f.Code == "DEFAULT-OUTBOUND" && f.ResourceId == sn.Id);
        Assert.NotEqual("Bypass", p.PolicyCheck);
    }

    [Fact]
    public void Mixed_private_subnet_is_classified_by_the_nics_without_their_own_egress()
    {
        var (snap, sn) = Dev((inv, sn) =>
        {
            sn.DefaultOutboundAccess = false;
            Nic(inv, sn, "vm-a-nic", "10.30.1.4", "pip-a");
            Nic(inv, sn, "vm-b-nic", "10.30.1.5");
        });
        var p = PathOf(snap, sn);
        Assert.Equal(InternetEgress.NoOutbound, p.Internet);
        Assert.Contains("1 NIC with an instance public IP", p.InternetPath.Summary);
    }

    [Fact]
    public void Empty_private_subnet_has_no_outbound_but_no_finding()
    {
        var (snap, sn) = Dev((_, sn) => sn.DefaultOutboundAccess = false);
        Assert.Equal(InternetEgress.NoOutbound, PathOf(snap, sn).Internet);
        Assert.DoesNotContain(snap.Findings, f => f.Code == "NO-OUTBOUND" && f.ResourceId == sn.Id);
    }

    [Fact]
    public void Load_balancer_outbound_rule_backends_use_load_balancer_outbound()
    {
        var (snap, sn) = Dev((inv, sn) =>
        {
            var nic = Nic(inv, sn, "vm-dev-nic", "10.30.1.4");
            inv.LoadBalancers.Add(new LoadBalancer { Id = $"/subscriptions/{sn.SubscriptionId}/resourceGroups/{sn.ResourceGroup}/providers/Microsoft.Network/loadBalancers/lb-dev", Name = "lb-dev", Sku = "Standard", BackendNicIds = [nic.Id], OutboundNicIds = [nic.Id] });
        });
        var p = PathOf(snap, sn);
        Assert.Equal(InternetEgress.LoadBalancerOutbound, p.Internet);
        Assert.Contains("lb-dev", p.InternetPath.Summary);
    }

    [Fact]
    public void Nat_gateway_wins_over_instance_public_ip()
    {
        var snap = SampleEstate.Create();
        var sn = snap.Inventory.VirtualNetworks.SelectMany(v => v.Subnets).Single(s => s.Name == "snet-batch");
        Nic(snap.Inventory, sn, "vm-batch-nic", "10.20.4.4", "pip-batch-vm");
        Analyzer.Analyze(snap);
        Assert.Equal(InternetEgress.NatGateway, PathOf(snap, sn).Internet);
    }

    [Fact]
    public void Split_default_route_to_an_appliance_is_called_out()
    {
        var (snap, sn) = Dev((inv, sn) =>
        {
            var rt = new RouteTable
            {
                Id = $"/subscriptions/{sn.SubscriptionId}/resourceGroups/{sn.ResourceGroup}/providers/Microsoft.Network/routeTables/rt-dev-split",
                Name = "rt-dev-split",
                Routes = [new RouteEntry { Name = "upper-half", AddressPrefix = "128.0.0.0/1", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" }],
            };
            inv.RouteTables.Add(rt);
            sn.RouteTableId = rt.Id;
        });
        var p = PathOf(snap, sn);
        Assert.Equal(InternetEgress.NativeInternet, p.Internet);
        Assert.Contains("128.0.0.0 up go to VirtualAppliance 10.0.1.4", p.InternetPath.Summary);
    }

    [Fact]
    public void Mapper_reads_outbound_and_snat_enabled_load_balancing_rules()
    {
        const string lb = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/loadBalancers/lb";
        const string nic = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces";
        var json = $$"""
        {
          "id": "{{lb}}", "name": "lb", "location": "uksouth", "sku": { "name": "Standard" },
          "properties": {
            "frontendIPConfigurations": [
              { "id": "{{lb}}/frontendIPConfigurations/pub", "name": "pub", "properties": { "publicIPAddress": { "id": "/x/publicIPAddresses/p" } } },
              { "id": "{{lb}}/frontendIPConfigurations/priv", "name": "priv", "properties": { "privateIPAddress": "10.0.0.9", "subnet": { "id": "/x/subnets/s" } } }
            ],
            "backendAddressPools": [
              { "id": "{{lb}}/backendAddressPools/a", "properties": { "backendIPConfigurations": [ { "id": "{{nic}}/nic-a/ipConfigurations/ipconfig1" } ] } },
              { "id": "{{lb}}/backendAddressPools/b", "properties": { "backendIPConfigurations": [ { "id": "{{nic}}/nic-b/ipConfigurations/ipconfig1" } ] } },
              { "id": "{{lb}}/backendAddressPools/c", "properties": { "backendIPConfigurations": [ { "id": "{{nic}}/nic-c/ipConfigurations/ipconfig1" } ] } },
              { "id": "{{lb}}/backendAddressPools/d", "properties": { "backendIPConfigurations": [ { "id": "{{nic}}/nic-d/ipConfigurations/ipconfig1" } ] } }
            ],
            "outboundRules": [ { "properties": { "backendAddressPool": { "id": "{{lb}}/backendAddressPools/a" } } } ],
            "loadBalancingRules": [
              { "properties": { "frontendIPConfiguration": { "id": "{{lb}}/frontendIPConfigurations/pub" }, "backendAddressPool": { "id": "{{lb}}/backendAddressPools/b" } } },
              { "properties": { "frontendIPConfiguration": { "id": "{{lb}}/frontendIPConfigurations/pub" }, "backendAddressPool": { "id": "{{lb}}/backendAddressPools/c" }, "disableOutboundSnat": true } },
              { "properties": { "frontendIPConfiguration": { "id": "{{lb}}/frontendIPConfigurations/priv" }, "backendAddressPool": { "id": "{{lb}}/backendAddressPools/d" } } }
            ]
          }
        }
        """;
        var mapped = Mappers.LoadBalancer(JsonDocument.Parse(json).RootElement);
        Assert.Equal(new[] { $"{nic}/nic-a", $"{nic}/nic-b" }, mapped.OutboundNicIds.OrderBy(x => x));
        Assert.Equal(4, mapped.BackendNicIds.Count);
    }
}
