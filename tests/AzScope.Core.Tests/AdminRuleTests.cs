using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G3: Azure Virtual Network Manager security admin rules, evaluated before NSGs in Exposure.</summary>
public class AdminRuleTests
{
    private const string Nm = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkManagers/nm-corp/securityAdminConfigurations/cfg-baseline/ruleCollections/rc/rules/";

    private static AdminRule Rule(string name, string access, int priority, string ports = "*", string source = "Internet") => new()
    {
        Id = Nm + name, NetworkManager = "nm-corp", Configuration = "cfg-baseline",
        Rule = new SecurityRule { Name = name, Access = access, Priority = priority, Direction = "Inbound", Protocol = "*",
            SourceAddressPrefixes = [source], DestinationAddressPrefixes = ["*"], SourcePortRanges = ["*"], DestinationPortRanges = [ports] },
    };

    private static Snapshot Sample(Action<Inventory> change)
    {
        var snap = SampleEstate.Create(analyze: false);
        change(snap.Inventory);
        Analyzer.Analyze(snap);
        return snap;
    }

    private static List<ExposureEntry> Exposure(Snapshot snap) => new ExposureAnalyzer(new NetworkIndex(snap.Inventory)).Run();

    private static VirtualNetwork App(Inventory inv) => inv.VirtualNetworks.Single(v => v.Id == SampleEstate.AppVnet);

    [Fact]
    public void Deny_admin_rule_closes_what_the_nsg_opens()
    {
        var snap = Sample(inv => App(inv).AdminRules = [Rule("deny-internet", "Deny", 10)]);
        Assert.DoesNotContain(Exposure(snap), e => e.Kind == ExposureKind.InstancePublicIp && e.Entry == "pip-vm-jump-01");
    }

    [Fact]
    public void Allow_admin_rule_leaves_the_decision_to_the_nsg()
    {
        var snap = Sample(inv => App(inv).AdminRules = [Rule("allow-internet", "Allow", 10)]);
        var jump = Assert.Single(Exposure(snap), e => e.Entry == "pip-vm-jump-01");
        Assert.Contains("allow-ssh-any (300)", jump.NsgRule);
        Assert.Contains(jump.Hops, h => h.Detail.StartsWith("Allowed, and the NSGs still decide"));
    }

    [Fact]
    public void Always_allow_skips_the_nsg_and_is_a_finding()
    {
        var snap = Sample(inv =>
        {
            // Every NSG now denies all inbound traffic first.
            foreach (var n in inv.NetworkSecurityGroups)
                n.Rules = [new SecurityRule { Name = "deny-all", Priority = 100, Direction = "Inbound", Access = "Deny", Protocol = "*",
                    SourceAddressPrefixes = ["*"], DestinationAddressPrefixes = ["*"], SourcePortRanges = ["*"], DestinationPortRanges = ["*"] }];
            inv.EffectiveNsgs.Clear();
            App(inv).AdminRules = [Rule("always-rdp", "AlwaysAllow", 10, "3389"), Rule("always-odd", "AlwaysAllow", 11, "8099", "10.0.0.0/8")];
        });
        var jump = Assert.Single(Exposure(snap), e => e.Entry == "pip-vm-jump-01");
        Assert.Equal("3389", jump.Ports);
        Assert.Contains("always-rdp", jump.NsgRule);
        var f = Assert.Single(snap.Findings, f => f.Code == "AVNM-ALWAYS-ALLOW-INTERNET");
        Assert.Equal(Severity.High, f.Severity);
        Assert.Equal(SampleEstate.AppVnet, f.ResourceId);
        Assert.Contains("pip-vm-jump-01", f.Detail);
    }

    [Fact]
    public void Always_allow_on_a_vnet_with_no_reachable_public_ip_is_not_a_finding()
    {
        var snap = Sample(inv =>
        {
            var index = new NetworkIndex(inv);
            var app = App(inv);
            inv.PublicIps.RemoveAll(ip => EdgeProtection.VnetOf(index, ip) == app.Id);
            foreach (var n in inv.NetworkInterfaces) n.PublicIpIds.RemoveAll(id => !inv.PublicIps.Any(p => p.Id == id));
            app.AdminRules = [Rule("always-rdp", "AlwaysAllow", 10, "3389")];
        });
        Assert.DoesNotContain(snap.Findings, f => f.Code == "AVNM-ALWAYS-ALLOW-INTERNET");
    }

    [Fact]
    public void Exposure_notes_say_when_admin_rules_were_not_read_or_come_from_several_managers()
    {
        var unread = Sample(_ => { });
        var a = new ExposureAnalyzer(new NetworkIndex(unread.Inventory)); a.Run();
        Assert.Contains(a.Notes, n => n.StartsWith("Network Manager admin rules weren't read"));

        var two = Sample(inv =>
        {
            var other = Rule("allow-web", "Allow", 20); other.NetworkManager = "nm-platform";
            App(inv).AdminRules = [Rule("deny-telnet", "Deny", 10, "23"), other];
        });
        var b = new ExposureAnalyzer(new NetworkIndex(two.Inventory)); b.Run();
        Assert.DoesNotContain(b.Notes, n => n.StartsWith("Network Manager admin rules weren't read"));
        Assert.Contains(b.Notes, n => n.Contains("2 network managers") && n.Contains("nm-platform"));
    }

    [Fact]
    public void Lower_priority_number_wins()
    {
        var snap = Sample(inv => App(inv).AdminRules = [Rule("deny-late", "Deny", 200), Rule("allow-first", "Allow", 100)]);
        Assert.Contains(Exposure(snap), e => e.Entry == "pip-vm-jump-01");
    }

    [Fact]
    public void Always_allow_from_a_private_range_is_not_a_finding()
    {
        var snap = Sample(inv => App(inv).AdminRules = [Rule("always-corp", "AlwaysAllow", 10, "*", "10.0.0.0/8")]);
        Assert.DoesNotContain(snap.Findings, f => f.Code == "AVNM-ALWAYS-ALLOW-INTERNET");
    }

    [Fact]
    public void Mapper_reads_the_effective_rules_answer()
    {
        var rules = Mappers.AdminRules(JsonDocument.Parse("""
            {"value":[{"id":"__NM__r1","kind":"Custom","configurationDescription":"","properties":{"protocol":"Tcp",
              "sources":[{"addressPrefix":"Internet","addressPrefixType":"ServiceTag"}],"destinations":[],
              "sourcePortRanges":["0-65535"],"destinationPortRanges":["22","3389"],"access":"AlwaysAllow","priority":5,"direction":"Inbound"}}]}
            """.Replace("__NM__", Nm)).RootElement);
        var r = Assert.Single(rules);
        Assert.Equal("nm-corp", r.NetworkManager);
        Assert.Equal("cfg-baseline", r.Configuration);
        Assert.True(r.AlwaysAllow);
        Assert.Equal("r1", r.Rule.Name);
        Assert.Equal(["*"], r.Rule.DestinationAddressPrefixes);
        Assert.Equal(["*"], r.Rule.SourcePortRanges);
        Assert.Equal(["22", "3389"], r.Rule.DestinationPortRanges);
    }

    [Fact]
    public void Guard_allows_the_admin_rules_action()
    {
        var vnet = SampleEstate.AppVnet;
        Assert.True(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Post, $"{vnet}/listNetworkManagerEffectiveSecurityAdminRules"));
        Assert.False(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Post, $"{vnet}/subnets/x/prepareNetworkPolicies"));
    }
}
