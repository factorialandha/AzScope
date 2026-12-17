using AzScope.Core.Analysis;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>The Inbound flows grid: what firewall rules let into Azure. Reads the snapshot only.</summary>
public class InboundFlowTests
{
    private static List<InboundFlow> Run(Action<Inventory>? change = null)
    {
        var snap = SampleEstate.Create(analyze: false);
        change?.Invoke(snap.Inventory);
        return new InboundFlowAnalyzer(new NetworkIndex(snap.Inventory)).Run();
    }

    [Fact]
    public void Dnat_and_on_premises_rules_are_inbound_and_azure_sourced_rules_are_not()
    {
        var flows = Run();
        var dnat = Assert.Single(flows, f => f.RuleType == "DNAT");
        Assert.Equal("web-https-in", dnat.Rule);
        Assert.Equal(InboundSourceKind.AnySource, dnat.SourceKind);
        Assert.Equal("10.10.1.4:443", dnat.Target);
        Assert.Contains("snet-web", dnat.TargetWhere);
        Assert.Equal("fwp-prod", dnat.Policy);
        Assert.Equal(ExposureRisk.Medium, dnat.Risk);

        var dc = Assert.Single(flows, f => f.Rule == "dc-to-spokes");
        Assert.Equal(InboundSourceKind.OnPremisesOrOther, dc.SourceKind);
        Assert.Equal("443, 1433", dc.Ports);
        Assert.Equal(ExposureRisk.Low, dc.Risk);

        // Sources inside the scanned VNets (spokes-to-dc, allow-dns) and outbound names (allow-ntp) aren't inbound.
        Assert.DoesNotContain(flows, f => f.Rule is "spokes-to-dc" or "allow-dns" or "allow-ntp");
    }

    [Fact]
    public void Inherited_parent_policy_rules_open_to_the_internet_are_high_risk()
    {
        var flows = Run(inv =>
        {
            var global = inv.FirewallPolicies.Single(p => p.Name == "fwp-global");
            global.RuleCollectionGroups[0].RuleCollections.Add(new()
            {
                Name = "net-inbound", Priority = 300, Kind = "Filter", Action = "Allow",
                Rules = [new() { Name = "rdp-from-partner", RuleType = "NetworkRule", SourceAddresses = ["52.10.20.0/24"], DestinationAddresses = ["10.10.1.0/24"], DestinationPorts = ["3389"], Protocols = ["TCP"] }],
            });
        });
        var rdp = Assert.Single(flows, f => f.Rule == "rdp-from-partner");
        Assert.True(rdp.Inherited);
        Assert.Equal("fwp-global", rdp.Policy);
        Assert.Equal(InboundSourceKind.Internet, rdp.SourceKind);
        Assert.Equal(ExposureRisk.High, rdp.Risk);
        Assert.Contains("3389", rdp.Why);
        Assert.Equal(rdp, flows[0]);   // riskiest first
    }

    [Fact]
    public void Application_rules_to_public_names_are_noted_not_listed()
    {
        var analyzer = new InboundFlowAnalyzer(new NetworkIndex(Mutate(inv =>
            inv.FirewallPolicies.Single(p => p.Name == "fwp-prod").RuleCollectionGroups[0].RuleCollections.Add(new()
            {
                Name = "app-onprem-web", Priority = 400, Kind = "Filter", Action = "Allow",
                Rules = [new() { Name = "onprem-to-web", RuleType = "ApplicationRule", SourceAddresses = ["10.100.0.0/14"], TargetFqdns = ["*.microsoft.com"], Protocols = ["Https:443"] }],
            }))));
        var flows = analyzer.Run();
        Assert.DoesNotContain(flows, f => f.Rule == "onprem-to-web");
        Assert.Contains(analyzer.Notes, n => n.StartsWith("1 application rule from outside Azure"));
    }

    private static Inventory Mutate(Action<Inventory> change)
    {
        var snap = SampleEstate.Create(analyze: false);
        change(snap.Inventory);
        return snap.Inventory;
    }
}
