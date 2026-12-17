using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>F2 Internet exposure against the sample estate. Reads the snapshot only.</summary>
public class ExposureTests
{
    private static readonly string Rg = $"/subscriptions/{SampleEstate.SubData}/resourceGroups/rg-data-prod/providers/Microsoft.Network";

    private static List<ExposureEntry> Run(Action<Inventory>? change = null)
    {
        var snap = SampleEstate.Create(analyze: false);
        change?.Invoke(snap.Inventory);
        return new ExposureAnalyzer(new NetworkIndex(snap.Inventory)).Run();
    }

    /// <summary>A public load balancer sending 8080 to a batch VM, with an NSG rule that allows it from anywhere.</summary>
    private static void PublicLb(Inventory inv)
    {
        var nic = new NetworkInterface { Id = $"{Rg}/networkInterfaces/vm-batch-01-nic", Name = "vm-batch-01-nic", SubnetId = $"{SampleEstate.DataVnet}/subnets/snet-batch",
            PrivateIpAddress = "10.20.4.4", PrivateIpAddresses = ["10.20.4.4"], VirtualMachineId = $"/subscriptions/{SampleEstate.SubData}/resourceGroups/rg-data-prod/providers/Microsoft.Compute/virtualMachines/vm-batch-01" };
        inv.NetworkInterfaces.Add(nic);
        inv.PublicIps.Add(new() { Id = $"{Rg}/publicIPAddresses/pip-lb-batch", Name = "pip-lb-batch", IpAddress = "20.90.14.12" });
        inv.LoadBalancers.Add(new()
        {
            Id = $"{Rg}/loadBalancers/lb-batch-pub", Name = "lb-batch-pub", Sku = "Standard", BackendNicIds = [nic.Id],
            Frontends = [new() { Name = "fe-public", PublicIpId = $"{Rg}/publicIPAddresses/pip-lb-batch" }],
            InboundRules = [new() { Name = "http-8080", Kind = "Rule", Protocol = "Tcp", FrontendPort = 8080, BackendPort = 8080, FrontendName = "fe-public", BackendNicIds = [nic.Id] }],
        });
        inv.NetworkSecurityGroups.Single(n => n.Name == "nsg-batch").Rules.Add(new()
        {
            Name = "allow-lb-8080", Priority = 300, Direction = "Inbound", Access = "Allow", Protocol = "Tcp",
            SourceAddressPrefixes = ["Internet"], SourcePortRanges = ["*"], DestinationAddressPrefixes = ["*"], DestinationPortRanges = ["8080"],
        });
    }

    [Fact]
    public void A_vm_with_its_own_public_ip_and_open_nsg_is_high_and_unfiltered()
    {
        var jump = Assert.Single(Run(), e => e.Kind == ExposureKind.InstancePublicIp);
        Assert.Equal("pip-vm-jump-01", jump.Entry);
        Assert.Equal("20.68.14.7", jump.PublicIp);
        Assert.Equal("vm-jump-01 · snet-web", jump.Target);
        Assert.Equal(ExposureRisk.High, jump.Risk);
        Assert.True(jump.Unfiltered);
        Assert.Equal("None", jump.InFront);
        Assert.Contains("allow-ssh-any (300)", jump.NsgRule);
        // snet-web's 0.0.0.0/0 UDR widens VirtualNetwork, so AllowVnetInBound admits the internet on every port.
        Assert.Equal("all", jump.Ports);
        Assert.Contains(jump.Hops, h => h.Detail.Contains("VirtualNetwork includes 0.0.0.0/0") && h.Detail.Contains("admits internet sources"));
        Assert.Contains("asymmetric routing", jump.Why);
        Assert.Equal(HopVerdict.Source, jump.Hops[0].Verdict);
        Assert.Equal(HopVerdict.Reached, jump.Hops[^1].Verdict);
    }

    [Fact]
    public void A_public_ip_on_a_subnet_without_a_default_udr_lists_only_the_ports_its_nsg_allows()
    {
        var e = Assert.Single(Run(inv =>
        {
            // Move the jump box's subnet off the forced-tunnel route table.
            inv.VirtualNetworks.Single(v => v.Id == SampleEstate.AppVnet).Subnets.Single(s => s.Name == "snet-web").RouteTableId = null;
            inv.EffectiveRoutes.Clear();
        }), x => x.Kind == ExposureKind.InstancePublicIp);
        Assert.Equal("22", e.Ports);
        Assert.Equal("allow-ssh-any (300)", e.NsgRule);
        Assert.StartsWith("SSH is open to any internet address", e.Why);
        Assert.DoesNotContain("asymmetric", e.Why);
    }

    [Fact]
    public void A_firewall_dnat_rule_is_fronted_by_the_firewall_and_checked_against_the_firewall_source()
    {
        var dnat = Assert.Single(Run(), e => e.Kind == ExposureKind.FirewallDnat);
        Assert.Equal("afw-hub-uks DNAT web-https-in", dnat.Entry);
        Assert.Equal("Azure Firewall DNAT", dnat.InFront);
        Assert.False(dnat.Unfiltered);
        Assert.Equal(ExposureRisk.Low, dnat.Risk);
        Assert.Equal("allow-https-from-fw (100)", dnat.NsgRule);   // the NSG sees the firewall's SNAT address
        Assert.Equal(Evidence.Confirmed, dnat.Evidence);           // effective rules on vm-web-01-nic
        Assert.Contains(dnat.Hops, h => h.Verdict == HopVerdict.Translate && h.Detail.Contains("20.50.1.10:443 → 10.10.1.4:443"));
    }

    [Fact]
    public void A_public_load_balancer_rule_to_an_open_backend_is_medium()
    {
        var lb = Assert.Single(Run(PublicLb), e => e.Kind == ExposureKind.LoadBalancer);
        Assert.Equal("lb-batch-pub", lb.Entry);
        Assert.Equal("8080", lb.Ports);
        Assert.Equal("allow-lb-8080 (300)", lb.NsgRule);
        Assert.Equal(ExposureRisk.Medium, lb.Risk);
        Assert.True(lb.Unfiltered);
    }

    [Fact]
    public void A_closed_nsg_means_no_exposure_entry()
    {
        var list = Run(inv =>
        {
            PublicLb(inv);
            inv.NetworkSecurityGroups.Single(n => n.Name == "nsg-batch").Rules.RemoveAll(r => r.Name == "allow-lb-8080");
        });
        Assert.DoesNotContain(list, e => e.Kind == ExposureKind.LoadBalancer);
    }

    /// <summary>Takes every NSG off snet-web and the jump box NIC, and sets the jump box public IP's SKU.</summary>
    private static Action<Inventory> NoNsgOnJump(string sku) => inv =>
    {
        inv.VirtualNetworks.Single(v => v.Id == SampleEstate.AppVnet).Subnets.Single(s => s.Name == "snet-web").NetworkSecurityGroupId = null;
        inv.NetworkInterfaces.Single(n => n.Name == "vm-jump-01-nic").NetworkSecurityGroupId = null;
        inv.EffectiveNsgs.Clear();
        inv.PublicIps.Single(p => p.Name == "pip-vm-jump-01").Sku = sku;
    };

    [Fact]
    public void A_standard_public_ip_with_no_nsg_is_not_exposed_and_says_why()
    {
        var snap = SampleEstate.Create(analyze: false);
        NoNsgOnJump("Standard")(snap.Inventory);
        var analyzer = new ExposureAnalyzer(new NetworkIndex(snap.Inventory));
        Assert.DoesNotContain(analyzer.Run(), e => e.Kind == ExposureKind.InstancePublicIp);
        var note = Assert.Single(analyzer.Notes, n => !n.StartsWith("Network Manager admin rules"));
        Assert.Contains("vm-jump-01", note);
        Assert.Contains(ExposureAnalyzer.StandardNote, note);
    }

    [Fact]
    public void A_basic_public_ip_with_no_nsg_is_open_on_every_port_and_high()
    {
        var e = Assert.Single(Run(NoNsgOnJump("Basic")), x => x.Kind == ExposureKind.InstancePublicIp);
        Assert.Equal("all", e.Ports);
        Assert.Equal(ExposureRisk.High, e.Risk);
        Assert.Equal("No NSG", e.NsgRule);
        Assert.Equal(Evidence.Inferred, e.Evidence);
        Assert.Contains("retired on 30 September 2025", e.Why);
        Assert.Contains(e.Hops, h => h.Title == "No NSG on snet-web" && h.Verdict == HopVerdict.Allow);
    }

    [Fact]
    public void A_standard_public_ip_with_an_nsg_allow_is_still_exposed()
    {
        var jump = Assert.Single(Run(), e => e.Kind == ExposureKind.InstancePublicIp);
        Assert.Equal("Standard", SampleEstate.Create(analyze: false).Inventory.PublicIps.Single(p => p.Name == "pip-vm-jump-01").Sku);
        Assert.Contains("allow-ssh-any (300)", jump.NsgRule);
        Assert.Equal(ExposureRisk.High, jump.Risk);
    }

    [Theory]
    [InlineData("Standard", false)]
    [InlineData("Basic", true)]
    public void A_load_balancer_with_no_backend_nsg_follows_its_sku(string sku, bool exposed)
    {
        var list = Run(inv =>
        {
            PublicLb(inv);
            inv.LoadBalancers.Single(l => l.Name == "lb-batch-pub").Sku = sku;
            inv.PublicIps.Single(p => p.Name == "pip-lb-batch").Sku = sku;
            inv.VirtualNetworks.Single(v => v.Id == SampleEstate.DataVnet).Subnets.Single(s => s.Name == "snet-batch").NetworkSecurityGroupId = null;
            inv.EffectiveNsgs.Clear();
        });
        var lb = list.SingleOrDefault(e => e.Kind == ExposureKind.LoadBalancer);
        Assert.Equal(exposed, lb is not null);
        if (lb is null) return;
        Assert.Equal("8080", lb.Ports);
        Assert.Equal(ExposureRisk.High, lb.Risk);
        Assert.Contains("retired", lb.Why);
    }

    [Theory]
    [InlineData(true, false, ExposureRisk.Low, false)]
    [InlineData(true, true, ExposureRisk.Medium, false)]
    [InlineData(false, false, ExposureRisk.Medium, true)]
    public void Application_gateway_risk_follows_the_waf(bool waf, bool detection, ExposureRisk risk, bool unfiltered)
    {
        var e = Assert.Single(Run(inv =>
        {
            inv.PublicIps.Add(new() { Id = $"{Rg}/publicIPAddresses/pip-agw", Name = "pip-agw", IpAddress = "51.140.20.10" });
            inv.ApplicationGateways.Add(new()
            {
                Id = $"{Rg}/applicationGateways/agw-web", Name = "agw-web", PublicIpIds = [$"{Rg}/publicIPAddresses/pip-agw"], ListenerCount = 2,
                BackendNicIds = inv.NetworkInterfaces.Where(n => n.Name == "vm-web-01-nic").Select(n => n.Id).ToList(),
                WafConfigEnabled = waf, WafMode = detection ? "Detection" : "Prevention",
            });
        }), x => x.Kind == ExposureKind.AppGateway);
        Assert.Equal(risk, e.Risk);
        Assert.Equal(unfiltered, e.Unfiltered);
        Assert.Equal("snet-web backend pool", e.Target);
        Assert.Equal("2 listeners", e.Ports);
    }

    [Fact]
    public void Summary_counts_paths_and_unfiltered_ones_and_csv_has_a_row_each()
    {
        var snap = SampleEstate.Create(analyze: false);
        PublicLb(snap.Inventory);
        var list = new ExposureAnalyzer(new NetworkIndex(snap.Inventory)).Run();
        Assert.Equal("3 inbound paths from the internet · 2 reach a workload with no firewall or WAF in front", ExposureAnalyzer.Summary(list));
        Assert.Equal(ExposureRisk.High, list[0].Risk);   // sorted by risk
        var csv = Csv.Exposure(snap).Trim().Split('\n');
        Assert.Equal(4, csv.Length);
    }

    [Fact]
    public void Load_balancer_rules_and_inbound_nat_rules_are_mapped()
    {
        const string json = """
        {"id":"/s/lb","name":"lb","type":"microsoft.network/loadbalancers","properties":{
          "frontendIPConfigurations":[{"id":"/s/lb/frontendIPConfigurations/fe","name":"fe","properties":{"publicIPAddress":{"id":"/s/pip"}}}],
          "backendAddressPools":[{"id":"/s/lb/backendAddressPools/pool","properties":{"backendIPConfigurations":[{"id":"/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/ip1"}]}}],
          "loadBalancingRules":[{"name":"web","properties":{"protocol":"Tcp","frontendPort":80,"backendPort":8080,"frontendIPConfiguration":{"id":"/s/lb/frontendIPConfigurations/fe"},"backendAddressPool":{"id":"/s/lb/backendAddressPools/pool"}}}],
          "inboundNatRules":[{"name":"rdp","properties":{"protocol":"Tcp","frontendPort":50001,"backendPort":3389,"frontendIPConfiguration":{"id":"/s/lb/frontendIPConfigurations/fe"},"backendIPConfiguration":{"id":"/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/nic2/ipConfigurations/ip1"}}}]}}
        """;
        using var doc = JsonDocument.Parse(json);
        var lb = Mappers.LoadBalancer(doc.RootElement);
        Assert.Equal(2, lb.InboundRules.Count);
        var web = lb.InboundRules[0];
        Assert.Equal(("web", "Rule", 80, 8080, "fe"), (web.Name, web.Kind, web.FrontendPort, web.BackendPort, web.FrontendName));
        Assert.Equal(["/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/nic1"], web.BackendNicIds);
        var rdp = lb.InboundRules[1];
        Assert.Equal(("Nat", 50001, 3389), (rdp.Kind, rdp.FrontendPort, rdp.BackendPort));
        Assert.Equal(["/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/nic2"], rdp.BackendNicIds);
    }
}
