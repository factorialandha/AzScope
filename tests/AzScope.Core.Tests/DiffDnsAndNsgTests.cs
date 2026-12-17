using AzScope.Core.Analysis;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

public class DiffDnsAndNsgTests
{
    private static Snapshot Changed()
    {
        var snap = Snapshot.FromJson(SampleEstate.Create(analyze: false).ToJson());
        var inv = snap.Inventory;
        // Someone removes the spoke's default route to the firewall...
        var rt = inv.RouteTables.First(t => t.Routes.Any(r => r.Name == "default-via-fw") && t.Id.Contains(SampleEstate.SubApp));
        rt.Routes.RemoveAll(r => r.Name == "default-via-fw");
        // ...adds a subnet, and opens RDP.
        var vnet = inv.VirtualNetworks.First(v => v.SubscriptionId == SampleEstate.SubApp);
        vnet.Subnets.Add(new Subnet { Id = vnet.Id + "/subnets/snet-new", Name = "snet-new", AddressPrefixes = ["10.10.9.0/24"] });
        var nsg = inv.NetworkSecurityGroups.First(n => n.Name == "nsg-web");
        nsg.Rules.Add(new SecurityRule { Name = "allow-rdp", Priority = 310, Direction = "Inbound", Access = "Allow", Protocol = "Tcp",
            SourceAddressPrefixes = ["Internet"], SourcePortRanges = ["*"], DestinationAddressPrefixes = ["*"], DestinationPortRanges = ["3389"] });
        snap.Meta.TakenAt = snap.Meta.TakenAt.AddDays(1);
        Analyzer.Analyze(snap);
        return snap;
    }

    [Fact]
    public void Identical_snapshots_have_no_differences()
    {
        var c = SnapshotDiff.Compare(SampleEstate.Create(), SampleEstate.Create());
        Assert.Empty(c.Changes);
        Assert.Equal("No differences.", c.Summary);
    }

    [Fact]
    public void Diff_reports_route_removal_new_subnet_and_egress_regression()
    {
        var c = SnapshotDiff.Compare(SampleEstate.Create(), Changed());

        var route = Assert.Single(c.Changes, x => x.Area == "Route table" && x.Kind == ChangeKind.Changed && x.ResourceId.Contains(SampleEstate.SubApp));
        Assert.Contains("removed default-via-fw (0.0.0.0/0 → VirtualAppliance 10.0.1.4)", route.Detail);

        Assert.Contains(c.Changes, x => x.Area == "Subnet" && x.Kind == ChangeKind.Added && x.Name == "snet-new" && x.Detail == "10.10.9.0/24");

        var path = c.Changes.First(x => x.Area == "Paths" && x.Name == "snet-api");
        Assert.Contains("internet egress: Azure Firewall →", path.Detail);
        Assert.True(path.Regression);

        Assert.Contains(c.Changes, x => x.Area == "NSG" && x.Detail.Contains("added allow-rdp (Inbound Allow 310)"));
        Assert.Contains(c.Changes, x => x.Area == "Findings" && x.Kind == ChangeKind.Added && x.Name.Contains("allow-rdp"));
        // Regressions sort first.
        Assert.True(c.Changes[0].Regression);
        Assert.StartsWith("Change,Area,Name", SnapshotDiff.ToCsv(c));
    }

    [Fact]
    public void Shadowed_nsg_rule_is_detected_and_reported()
    {
        var snap = SampleEstate.Create();
        var nsg = snap.Inventory.NetworkSecurityGroups.Single(n => n.Name == "nsg-api");
        var shadowed = NsgEvaluator.Shadowed(nsg);
        var (rule, by) = Assert.Single(shadowed);
        Assert.Equal("deny-web-legacy", rule.Name);
        Assert.Equal("allow-web", by.Name);
        Assert.Contains(snap.Findings, f => f.Code == "NSG-SHADOWED-RULE" && f.Detail.Contains("intent is overridden"));
        // Narrower earlier rules do not shadow broader later ones.
        Assert.Empty(NsgEvaluator.Shadowed(snap.Inventory.NetworkSecurityGroups.Single(n => n.Name == "nsg-web")));
    }

    [Fact]
    public void Dns_view_lists_linked_private_zones_per_vnet()
    {
        var snap = SampleEstate.Create();
        var idx = new NetworkIndex(snap.Inventory);
        var rows = DnsResolution.Vnets(idx);
        var app = rows.Single(r => r.SubscriptionId == SampleEstate.SubApp);
        Assert.Contains("privatelink.database.windows.net", app.Zones);
        var zone = Assert.Single(DnsResolution.Zones(idx));
        Assert.Equal(3, zone.LinkedVnetNames.Count);
    }

    [Fact]
    public void Dns_view_shows_the_private_resolver_and_forwarded_domains()
    {
        var snap = SampleEstate.Create();
        snap.Inventory.VirtualNetworks.Single(v => v.Id == SampleEstate.AppVnet).DnsServers = ["10.0.5.4"];
        var idx = new NetworkIndex(snap.Inventory);
        var app = DnsResolution.Vnets(idx).Single(r => r.VnetId == SampleEstate.AppVnet);
        Assert.Equal("10.0.5.4 DNS Private Resolver dnspr-hub-uks", app.ServedBy);
        Assert.Equal("corp.contoso.local → 10.100.1.10, 10.100.1.11", app.Forwarding);
        var dev = DnsResolution.Vnets(idx).Single(r => r.VnetId == SampleEstate.DevVnet);
        Assert.Equal("", dev.Forwarding);   // not linked to the ruleset
        var rule = Assert.Single(DnsResolution.Rules(idx));
        Assert.Equal("outside the scanned VNets", rule.TargetsWhere);   // on-premises, over the VPN
        Assert.DoesNotContain(snap.Findings, f => f.Code == "DNS-FORWARD-PUBLIC");

        // Forwarding to a public resolver is flagged, once per rule.
        snap.Inventory.DnsRulesets[0].Rules.Add(new DnsForwardingRule { Name = "pub", Domain = "partner.example.", Targets = ["8.8.8.8:53"] });
        var f = Assert.Single(DnsResolution.Findings(new NetworkIndex(snap.Inventory)));
        Assert.Equal(Severity.Low, f.Severity);
        Assert.Contains("8.8.8.8", f.Detail);
        Assert.Contains("3 VNets whose queries reach it", f.Detail);   // hub and data (Azure DNS, linked) and app (its DNS server is the hub inbound endpoint)
    }

    [Fact]
    public void A_linked_vnet_with_custom_dns_gets_no_forwarding_from_its_own_link()
    {
        var snap = SampleEstate.Create();
        // The data VNet is linked to the ruleset but sends its queries to an on-premises DNS server, so the ruleset never sees them.
        snap.Inventory.VirtualNetworks.Single(v => v.Id == SampleEstate.DataVnet).DnsServers = ["10.100.1.10"];
        var idx = new NetworkIndex(snap.Inventory);
        var data = DnsResolution.Vnets(idx).Single(r => r.VnetId == SampleEstate.DataVnet);
        Assert.Equal("", data.Forwarding);
        Assert.DoesNotContain(DnsResolution.QueryingVnets(snap.Inventory, snap.Inventory.DnsRulesets[0]), v => v.Id == SampleEstate.DataVnet);
    }

    [Theory]
    [InlineData("10.1.2.3:53", "10.1.2.3")]
    [InlineData("[fd00::53]:5353", "fd00::53")]
    [InlineData("fd00::53", "fd00::53")]
    public void Forwarding_target_ip_is_parsed_without_its_port(string target, string ip) => Assert.Equal(ip, DnsResolution.TargetIp(target));

    [Fact]
    public void Ipv6_forwarding_targets_show_without_brackets_and_are_redacted()
    {
        var snap = SampleEstate.Create();
        var rule = snap.Inventory.DnsRulesets[0].Rules[0];
        rule.Targets = ["[2001:db8:5::53]:53", "[2001:db8:5::54]:5353"];
        Assert.Equal("2001:db8:5::53, [2001:db8:5::54]:5353", rule.TargetsText);
        var red = new AzScope.Core.Export.SnapshotRedactor().Redact(snap);
        var json = System.Text.Json.JsonSerializer.Serialize(red, Snapshot.Json);
        Assert.DoesNotContain("2001:db8:5::53", json);
        Assert.DoesNotContain("2001:db8:5::54", json);
        Assert.True(red.Inventory.DnsRulesets[0].Rules[0].Targets[1].StartsWith("["), red.Inventory.DnsRulesets[0].Rules[0].Targets[1]);
        Assert.EndsWith("]:5353", red.Inventory.DnsRulesets[0].Rules[0].Targets[1]);
    }
}
