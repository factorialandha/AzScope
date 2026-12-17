using AzScope.Core.Analysis;
using AzScope.Core.Layout;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>Firewall DNAT rules drawn as inbound entry points: internet → firewall → private target.</summary>
public class DnatDiagramTests
{
    private static List<DiagramConnector> Inbound(Diagram d) => d.Connectors.Where(c => c.Layer == DiagramLayer.Inbound).ToList();

    [Fact]
    public void A_dnat_rule_draws_the_internet_to_the_firewall_and_on_to_the_target_subnet()
    {
        var snap = SampleEstate.Create();
        var d = DiagramLayout.Build(snap);
        var fw = d.Shapes.Single(s => s.Kind == ShapeKind.Firewall);
        var web = d.Shapes.Single(s => s.Kind == ShapeKind.Subnet && s.Label.StartsWith("snet-web"));

        var inbound = Assert.Single(Inbound(d), c => c.FromId == PathClassifier.InternetNode);
        Assert.Equal(fw.Id, inbound.ToId);
        Assert.Equal("DNAT · port 443", inbound.Label);
        Assert.Contains(inbound.Details, x => x.StartsWith("web-https-in (dnat-web)") && x.Contains("→ 10.10.1.4:443"));

        var onward = Assert.Single(Inbound(d), c => c.FromId == fw.Id);
        Assert.Equal(web.Id, onward.ToId);
        Assert.Equal("DNAT → 10.10.1.4:443", onward.Label);
        // Selecting the target subnet highlights its way in.
        Assert.Contains(web.ResourceId!, onward.SubnetIds);
        Assert.Contains(web.ResourceId!, inbound.SubnetIds);
        Assert.All(Inbound(d), c => Assert.True(c.Points.Count >= 2));
    }

    [Fact]
    public void Many_rules_share_one_line_per_target_and_list_every_rule_on_hover()
    {
        var snap = SampleEstate.Create(analyze: false);
        var nat = snap.Inventory.FirewallPolicies.SelectMany(p => p.RuleCollectionGroups).SelectMany(g => g.RuleCollections).Single(c => c.Kind == "Nat");
        for (int i = 0; i < 4; i++)
            nat.Rules.Add(new FirewallRule { Name = $"rdp-{i}", RuleType = "NatRule", SourceAddresses = ["*"], DestinationAddresses = ["20.50.1.10"],
                DestinationPorts = [$"{50000 + i}"], Protocols = ["TCP"], TranslatedAddress = $"10.10.1.{10 + i}", TranslatedPort = "3389" });
        Analyzer.Analyze(snap);
        var d = DiagramLayout.Build(snap);

        var inbound = Assert.Single(Inbound(d), c => c.FromId == PathClassifier.InternetNode);
        Assert.Equal("DNAT · 5 rules · 4 high risk", inbound.Label);
        Assert.Equal(5, inbound.Details.Count);
        var onward = Assert.Single(Inbound(d), c => c.FromId != PathClassifier.InternetNode);
        Assert.Equal("DNAT · 5 rules · 4 high risk", onward.Label);
        Assert.Contains(onward.Details, x => x.StartsWith("rdp-2") && x.EndsWith("high risk"));
    }

    [Fact]
    public void Split_mode_gives_each_rule_its_own_source_and_runs_its_line_to_the_target()
    {
        var snap = SampleEstate.Create(analyze: false);
        var nat = snap.Inventory.FirewallPolicies.SelectMany(p => p.RuleCollectionGroups).SelectMany(g => g.RuleCollections).Single(c => c.Kind == "Nat");
        nat.Rules.Add(new FirewallRule { Name = "rdp-in", RuleType = "NatRule", SourceAddresses = ["*"], DestinationAddresses = ["20.50.1.10"],
            DestinationPorts = ["50001"], Protocols = ["TCP"], TranslatedAddress = "10.10.1.10", TranslatedPort = "3389" });
        nat.Rules.Add(new FirewallRule { Name = "dc-sftp", RuleType = "NatRule", SourceAddresses = ["10.100.1.0/24", "10.100.2.0/24"], DestinationAddresses = ["20.50.1.10"],
            DestinationPorts = ["2222"], Protocols = ["TCP"], TranslatedAddress = "10.10.1.4", TranslatedPort = "22" });
        Analyzer.Analyze(snap);
        var fw = DiagramLayout.Key(snap.Inventory.Firewalls[0].Id);

        var grouped = DiagramLayout.Build(snap);
        Assert.Single(Inbound(grouped), c => c.ToId == fw);
        Assert.DoesNotContain(grouped.Shapes, s => s.Kind == ShapeKind.DnatSource);

        var d = DiagramLayout.Build(snap, new LayoutOptions { SplitDnatRules = true });
        var sources = d.Shapes.Where(s => s.Kind == ShapeKind.DnatSource).ToList();
        Assert.Equal(3, sources.Count);
        // Each rule starts at its own node, not the shared internet or on-premises node.
        Assert.DoesNotContain(Inbound(d), c => c.FromId is PathClassifier.InternetNode or PathClassifier.OnPremNode);
        var sftp = Assert.Single(sources, s => s.Label == "dc-sftp");
        Assert.Contains("from 10.100.1.0/24", sftp.Lines);
        Assert.Contains("from 10.100.2.0/24", sftp.Lines);
        Assert.Contains(sftp.Lines, l => l.StartsWith("to 20.50.1.10 port 2222"));
        Assert.Equal("on-premises", sftp.Icon);
        var rdp = Assert.Single(sources, s => s.Label == "rdp-in");
        Assert.True(rdp.Warning);
        Assert.Contains("from any source", rdp.Lines);

        // One line per rule into the firewall and one per rule on to the VM that holds the translated address.
        foreach (var src in sources)
        {
            var into = Assert.Single(Inbound(d), c => c.FromId == src.Id);
            Assert.Equal(fw, into.ToId);
            Assert.True(into.Points.Count >= 2);
        }
        var onward = Inbound(d).Where(c => c.FromId == fw).ToList();
        Assert.Equal(3, onward.Count);
        var vm = d.Shapes.Single(s => s.Kind is ShapeKind.Workload or ShapeKind.ExposedNic && s.Data.GetValueOrDefault("PrivateIp", "").Split(", ").Contains("10.10.1.4"));
        Assert.Equal(2, onward.Count(c => c.ToId == vm.Id));
        var jump = d.Shapes.Single(s => s.Kind is ShapeKind.Workload or ShapeKind.ExposedNic && s.Data.GetValueOrDefault("PrivateIp", "").Split(", ").Contains("10.10.1.10"));
        Assert.Single(onward, c => c.ToId == jump.Id);
        var web = d.Shapes.Single(s => s.Kind == ShapeKind.Subnet && s.Label.StartsWith("snet-web"));
        Assert.All(onward, c => Assert.Contains(web.ResourceId!, c.SubnetIds));
        // The sources sit above everything else.
        Assert.All(d.Shapes.Except(sources), s => Assert.True(s.Y >= sources.Max(x => x.Y + x.H)));
        Assert.Empty(RoutingClearanceTests.Crossings(d));

        // Clicking either line of a rule highlights its whole path, source to end point, and no other rule's lines.
        var sftpInto = Inbound(d).Single(c => c.FromId == sftp.Id);
        var sftpOn = Inbound(d).Single(c => c.FromId == fw && c.DnatRule == sftp.Id);
        foreach (var clicked in new[] { sftpInto, sftpOn })
        {
            var focus = DiagramFocus.ForConnector(d, clicked.Id)!;
            Assert.Equal(new[] { sftpInto.Id, sftpOn.Id }.Order(), focus.Connectors.Order());
            Assert.Contains(sftp.Id, focus.Shapes);
            Assert.Contains(fw, focus.Shapes);
            Assert.Contains(vm.Id, focus.Shapes);
            Assert.Contains(web.Id, focus.Lit(d));
        }
        // Grouped: the line from the internet brings every line on from that firewall, and an onward line brings the line in.
        var gIn = Inbound(grouped).Single(c => c.ToId == fw);
        var gOn = Inbound(grouped).Where(c => c.FromId == fw).ToList();
        Assert.NotEmpty(gOn);
        var gFocus = DiagramFocus.ForConnector(grouped, gIn.Id)!;
        Assert.All(gOn, c => Assert.Contains(c.Id, gFocus.Connectors));
        Assert.All(gOn, c => Assert.Contains(c.ToId, gFocus.Shapes));
        Assert.Contains(gIn.Id, DiagramFocus.ForConnector(grouped, gOn[0].Id)!.Connectors);
    }

    [Fact]
    public void A_dnat_target_in_a_folded_spoke_ends_on_its_card()
    {
        var snap = SyntheticEstate.Create(subscriptions: 9, vnetsPerSubscription: 2, subnetsPerVnet: 2, nicsPerSubnet: 1);
        var fw = snap.Inventory.Firewalls[0];
        var target = snap.Inventory.VirtualNetworks.First(v => v.Name == "vnet-003-00").Subnets[0];
        var addr = target.AddressPrefixes[0].Split('/')[0][..^1] + "9";
        fw.ClassicRuleCollections.Add(new RuleCollectionGroup { Name = "classic", RuleCollections = [
            new() { Name = "nat", Priority = 100, Kind = "Nat", Action = "Dnat", Rules = [
                new() { Name = "app-in", RuleType = "NatRule", SourceAddresses = ["203.0.113.0/24"], DestinationAddresses = ["20.0.0.5"], DestinationPorts = ["8443"],
                        Protocols = ["TCP"], TranslatedAddress = addr, TranslatedPort = "443" }]}]});
        Analyzer.Analyze(snap);
        var d = DiagramLayout.Build(snap, new LayoutOptions { FoldSpokesAbove = 6 });

        var card = d.Shapes.Single(s => s.Kind == ShapeKind.Subscription && s.Data.GetValueOrDefault("SubscriptionId") == ResourceIds.SubscriptionOf(target.Id));
        Assert.True(DiagramLayout.IsFolded(card));
        var onward = Assert.Single(Inbound(d), c => c.FromId == DiagramLayout.Key(fw.Id));
        Assert.Equal(card.Id, onward.ToId);
        Assert.Contains(target.Id, onward.SubnetIds);
        Assert.DoesNotContain(d.Shapes, s => s.Kind == ShapeKind.External);
    }

    [Fact]
    public void Exports_carry_the_inbound_layer()
    {
        var snap = SampleEstate.Create();
        var svg = AzScope.Core.Export.SvgExporter.Render(DiagramLayout.Build(snap));
        Assert.Contains(AzScope.Core.Export.ExportPalette.Inbound, svg);
        Assert.Contains("Inbound (DNAT)", svg);
        var html = AzScope.Core.Export.HtmlReport.Render(snap);
        Assert.Contains("data-layer=\"Inbound\"", html);
        Assert.Contains("<title>DNAT · port 443", html);
    }
}
