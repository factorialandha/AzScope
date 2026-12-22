using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Layout;
using AzScope.Core.Model;

namespace AzScope.Core.Tests;

/// <summary>
/// Ways in that Exposure used to miss: scale sets and IP-based pools behind a load balancer, application security groups,
/// backends after the first, Application Gateway WAF modes, UDP, and rules open to a large public range.
/// </summary>
public class MissedExposureTests
{
    private const string Rg = "/subscriptions/s/resourceGroups/r/providers";
    private const string Vnet = $"{Rg}/Microsoft.Network/virtualNetworks/v";
    private const string Subnet = $"{Vnet}/subnets/app";
    private const string Nsg = $"{Rg}/Microsoft.Network/networkSecurityGroups/nsg";
    private const string Asg = $"{Rg}/Microsoft.Network/applicationSecurityGroups/web";
    private const string Pip = $"{Rg}/Microsoft.Network/publicIPAddresses/pip";
    private const string LbId = $"{Rg}/Microsoft.Network/loadBalancers/lb";
    private const string SetId = $"{Rg}/Microsoft.Compute/virtualMachineScaleSets/ss";

    private static SecurityRule Allow(string port, string source = "Internet", string protocol = "Tcp", string destination = "*", int priority = 100, string access = "Allow") => new()
    {
        Name = $"{access.ToLowerInvariant()}-{priority}", Priority = priority, Direction = "Inbound", Access = access, Protocol = protocol, SourceAddressPrefixes = [source],
        SourcePortRanges = ["*"], DestinationAddressPrefixes = [destination], DestinationPortRanges = [port],
    };

    private static Inventory Estate(params SecurityRule[] rules) => new()
    {
        PaasRead = true, EntryPointsRead = true,
        VirtualNetworks = [new() { Id = Vnet, Name = "v", AddressPrefixes = ["10.0.0.0/16"],
            Subnets = [new() { Id = Subnet, Name = "app", AddressPrefixes = ["10.0.1.0/24"], NetworkSecurityGroupId = Nsg }] }],
        NetworkSecurityGroups = [new() { Id = Nsg, Name = "nsg", Rules = [.. rules] }],
        PublicIps = [new() { Id = Pip, Name = "pip", IpAddress = "20.1.2.3", Sku = "Standard" }],
    };

    private static NetworkInterface Nic(string name, string ip, bool publicIp = false, string? nsg = null, params string[] asgs) => new()
    {
        Id = $"{Rg}/Microsoft.Network/networkInterfaces/{name}", Name = name, SubnetId = Subnet, PrivateIpAddress = ip, PrivateIpAddresses = [ip],
        PublicIpIds = publicIp ? [Pip] : [], NetworkSecurityGroupId = nsg, AsgIds = [.. asgs],
    };

    private static Inventory Vm(params SecurityRule[] rules)
    {
        var inv = Estate(rules);
        inv.NetworkInterfaces.Add(Nic("vm", "10.0.1.4", publicIp: true));
        return inv;
    }

    private static (List<ExposureEntry> Rows, List<string> Notes) Run(Inventory inv)
    {
        var a = new ExposureAnalyzer(new NetworkIndex(inv));
        return (a.Run(), a.Notes);
    }

    private static T Map<T>(string json, Func<JsonElement, T> map) { using var d = JsonDocument.Parse(json); return map(d.RootElement); }

    /// <summary>A public load balancer as Resource Graph returns it, with one rule to one pool.</summary>
    private static LoadBalancer Lb(string pool, string rule = "\"protocol\":\"Tcp\",\"frontendPort\":443,\"backendPort\":443") => Map($$$$$$$$$"""
        {"id":"{{{{{{{{{LbId}}}}}}}}}","name":"lb","type":"microsoft.network/loadbalancers","sku":{"name":"Standard"},"properties":{
          "frontendIPConfigurations":[{"id":"{{{{{{{{{LbId}}}}}}}}}/frontendIPConfigurations/fe","name":"fe","properties":{"publicIPAddress":{"id":"{{{{{{{{{Pip}}}}}}}}}"}}}],
          "backendAddressPools":[{"id":"{{{{{{{{{LbId}}}}}}}}}/backendAddressPools/p","properties":{{{{{{{{{pool}}}}}}}}}}],
          "loadBalancingRules":[{"name":"web","properties":{{{{{{{{{{rule}}}}}}}}},"frontendIPConfiguration":{"id":"{{{{{{{{{LbId}}}}}}}}}/frontendIPConfigurations/fe"},"backendAddressPool":{"id":"{{{{{{{{{LbId}}}}}}}}}/backendAddressPools/p"}}}]}}
        """, Mappers.LoadBalancer);

    private const string ScaleSetPool = $$$$$$$$$"""
        {"backendIPConfigurations":[{"id":"{{{{{{{{{SetId}}}}}}}}}/virtualMachines/0/networkInterfaces/nic/ipConfigurations/ip"},{"id":"{{{{{{{{{SetId}}}}}}}}}/virtualMachines/1/networkInterfaces/nic/ipConfigurations/ip"}]}
        """;

    private static ScaleSet Set(string asgs = "") => Map($$$$$$$$$"""
        {"id":"{{{{{{{{{SetId}}}}}}}}}","name":"ss","type":"microsoft.compute/virtualmachinescalesets","properties":{"networkProfile":{"networkInterfaceConfigurations":[
          {"name":"nic","properties":{"ipConfigurations":[{"name":"ip","properties":{"subnet":{"id":"{{{{{{{{{Subnet}}}}}}}}}"},"applicationSecurityGroups":[{{{{{{{{{asgs}}}}}}}}}]}}]}}]}}}
        """, Mappers.ScaleSet);

    // ----- 1: scale sets and IP-based pools -----

    [Fact]
    public void A_scale_set_behind_a_public_load_balancer_is_listed_once()
    {
        var inv = Estate(Allow("443"));
        inv.LoadBalancers.Add(Lb(ScaleSetPool));
        inv.ScaleSets.Add(Set());
        var e = Assert.Single(Run(inv).Rows);
        Assert.Equal((ExposureKind.LoadBalancer, "443", "scale set ss · app", SetId), (e.Kind, e.Ports, e.Target, e.TargetResourceId));
        Assert.Empty(inv.LoadBalancers[0].BackendNicIds);
    }

    [Fact]
    public void A_load_balancer_with_only_a_scale_set_is_placed_in_its_vnet()
    {
        var inv = Estate();
        inv.LoadBalancers.Add(Lb(ScaleSetPool));
        inv.ScaleSets.Add(Set());
        inv.PublicIps[0].AttachedToId = LbId;
        Assert.Equal(Vnet, EdgeProtection.VnetOf(new NetworkIndex(inv), inv.PublicIps[0]));
    }

    [Fact]
    public void A_scale_set_whose_nsg_blocks_the_port_is_not_listed()
    {
        var inv = Estate(Allow("22"));
        inv.LoadBalancers.Add(Lb(ScaleSetPool));
        inv.ScaleSets.Add(Set());
        Assert.Empty(Run(inv).Rows);
    }

    [Fact]
    public void A_scale_set_that_was_not_read_leaves_a_note()
    {
        var inv = Estate(Allow("443"));
        inv.LoadBalancers.Add(Lb(ScaleSetPool));
        var (rows, notes) = Run(inv);
        Assert.Empty(rows);
        Assert.Contains(notes, n => n.StartsWith("lb: scale set ss behind its public frontend isn't in this snapshot"));
    }

    [Fact]
    public void An_older_snapshot_with_an_empty_pool_says_backends_were_not_read()
    {
        var inv = Estate(Allow("443"));
        var lb = Lb("{}");
        inv.LoadBalancers.Add(lb);
        Assert.DoesNotContain(Run(inv).Notes, n => n.Contains("older version"));
        lb.BackendsRead = false;
        Assert.Contains(Run(inv).Notes, n => n.StartsWith("lb: this snapshot is from an older version"));
    }

    [Theory]
    [InlineData("10.0.1.9", true)]
    [InlineData("10.9.0.9", false)]
    public void An_ip_based_pool_is_checked_at_its_address(string ip, bool found)
    {
        var inv = Estate(Allow("443", destination: "10.0.1.9"));
        inv.LoadBalancers.Add(Lb($$$$$$$$$"""{"loadBalancerBackendAddresses":[{"name":"a","properties":{"ipAddress":"{{{{{{{{{ip}}}}}}}}}","virtualNetwork":{"id":"{{{{{{{{{Vnet}}}}}}}}}"}}}]}"""));
        var (rows, notes) = Run(inv);
        if (found) Assert.Equal(("10.0.1.9 · app", Subnet), (Assert.Single(rows).Target, rows[0].TargetResourceId));
        else { Assert.Empty(rows); Assert.Contains(notes, n => n.Contains($"address {ip}")); }
    }

    [Fact]
    public void A_pool_address_tied_to_a_nic_is_that_nic()
    {
        var inv = Estate(Allow("443"));
        inv.NetworkInterfaces.Add(Nic("a", "10.0.1.5"));
        inv.LoadBalancers.Add(Lb($$$$$$$$$"""{"loadBalancerBackendAddresses":[{"name":"a","properties":{"ipAddress":"10.0.1.5","networkInterfaceIPConfiguration":{"id":"{{{{{{{{{inv.NetworkInterfaces[0].Id}}}}}}}}}/ipConfigurations/ip"}}}]}"""));
        Assert.Equal("a · app", Assert.Single(Run(inv).Rows).Target);
    }

    [Fact]
    public void With_floating_ip_the_nsg_sees_the_frontend_address()
    {
        // The shape AKS creates: the NSG rule names the load balancer's public IP.
        var inv = Estate(Allow("443", destination: "20.1.2.3"));
        inv.ScaleSets.Add(Set());
        inv.LoadBalancers.Add(Lb(ScaleSetPool));
        Assert.Empty(Run(inv).Rows);
        inv.LoadBalancers[0] = Lb(ScaleSetPool, "\"protocol\":\"Tcp\",\"frontendPort\":443,\"backendPort\":443,\"enableFloatingIP\":true");
        Assert.Single(Run(inv).Rows);
    }

    // ----- 2: application security groups -----

    private static SecurityRule ToGroup(string port)
    {
        var r = Allow(port, destination: "asg:web");
        r.DestinationAsgIds = [Asg];
        return r;
    }

    [Fact]
    public void A_rule_that_targets_a_group_opens_only_its_members()
    {
        var inv = Estate(ToGroup("3389"));
        inv.NetworkInterfaces.Add(Nic("vm", "10.0.1.4", publicIp: true, null, Asg.ToUpperInvariant()));
        var e = Assert.Single(Run(inv).Rows);
        Assert.Equal(("3389", ExposureRisk.High), (e.Ports, e.Risk));
        inv.NetworkInterfaces[0].AsgIds = [];
        Assert.Empty(Run(inv).Rows);
    }

    [Fact]
    public void Groups_apply_to_scale_sets_and_to_effective_rules()
    {
        var inv = Estate(ToGroup("443"));
        inv.LoadBalancers.Add(Lb(ScaleSetPool));
        inv.ScaleSets.Add(Set($$$$$$$$$"""{"id":"{{{{{{{{{Asg}}}}}}}}}"}"""));
        Assert.Single(Run(inv).Rows);

        inv = Estate(ToGroup("443"));
        inv.NetworkInterfaces.Add(Nic("vm", "10.0.1.4", publicIp: true, null, Asg));
        inv.EffectiveNsgs[inv.NetworkInterfaces[0].Id] = [new() { NsgId = Nsg, Rules = [Allow("443", destination: "asg:web")] }];
        Assert.Equal(Evidence.Confirmed, Assert.Single(Run(inv).Rows).Evidence);
    }

    [Fact]
    public void Group_membership_is_mapped_and_an_older_snapshot_says_it_was_not_read()
    {
        var nic = Map($$$$$$$$$"""{"id":"/n","name":"n","properties":{"ipConfigurations":[{"properties":{"subnet":{"id":"{{{{{{{{{Subnet}}}}}}}}}"},"applicationSecurityGroups":[{"id":"{{{{{{{{{Asg}}}}}}}}}"}]}}]}}""", Mappers.Nic);
        Assert.Equal([Asg], nic.AsgIds);
        var nsg = Map($$$$$$$$$"""{"id":"/g","name":"g","properties":{"securityRules":[{"name":"r","properties":{"direction":"Inbound","access":"Allow","protocol":"Tcp","priority":100,"sourceAddressPrefix":"*","destinationPortRange":"443","destinationApplicationSecurityGroups":[{"id":"{{{{{{{{{Asg}}}}}}}}}"}]}}]}}""", Mappers.Nsg);
        Assert.Equal([Asg], nsg.Rules.Single(r => r.Name == "r").DestinationAsgIds);

        var inv = Estate(Allow("443", destination: "asg:web"));
        inv.NetworkInterfaces.Add(Nic("vm", "10.0.1.4", publicIp: true));
        inv.NetworkInterfaces[0].AsgIds = null;
        Assert.Contains(Run(inv).Notes, n => n.StartsWith("Some NSG rules target application security groups"));
    }

    [Fact]
    public void Reachability_matches_groups_on_both_ends()
    {
        var rule = ToGroup("443");
        (rule.SourceAddressPrefixes, rule.SourceAsgIds) = (["asg:client"], [Asg + "-client"]);
        SecurityRule[] rules = [rule, Allow("*", "*", "*", priority: 200, access: "Deny")];
        var inv = Estate(rules);
        inv.NetworkInterfaces.AddRange([Nic("client", "10.0.1.4", asgs: Asg + "-client"), Nic("server", "10.0.1.5", asgs: Asg)]);
        ReachVerdict Check() => new ReachabilityChecker(new NetworkIndex(inv)).Check(new(Subnet, "10.0.1.5", "Tcp", 443, "10.0.1.4")).Verdict;
        Assert.Equal(ReachVerdict.Allowed, Check());
        // Effective rules, as Azure returns them, don't carry the group ids.
        var effective = Allow("443", "asg:client", destination: "asg:web");
        inv.EffectiveNsgs[inv.NetworkInterfaces[1].Id] = [new() { NsgId = Nsg, Rules = [effective, rules[1]] }];
        inv.EffectiveNsgs[inv.NetworkInterfaces[0].Id] = inv.EffectiveNsgs[inv.NetworkInterfaces[1].Id];
        Assert.Equal(ReachVerdict.Allowed, Check());
        inv.NetworkInterfaces[0].AsgIds = [];
        Assert.Equal(ReachVerdict.Blocked, Check());
    }

    [Fact]
    public void Redaction_keeps_group_matches_and_hides_the_names()
    {
        var snap = new Snapshot { Inventory = Estate(ToGroup("443")) };
        snap.Inventory.NetworkInterfaces.Add(Nic("vm", "10.0.1.4", publicIp: true, null, Asg));
        snap.Inventory.NetworkSecurityGroups[0].Rules[0].DestinationAddressPrefixes = ["asg:secret-group"];
        snap.Inventory.NetworkSecurityGroups[0].Rules[0].DestinationAsgIds = [Asg.Replace("/web", "/secret-group")];
        snap.Inventory.NetworkInterfaces[0].AsgIds = [Asg.Replace("/web", "/secret-group")];
        var copy = new SnapshotRedactor().Redact(snap);
        Assert.DoesNotContain("secret-group", JsonSerializer.Serialize(copy.Inventory));
        Assert.Single(Run(copy.Inventory).Rows);
    }

    // ----- 3: every load balancer backend -----

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void An_open_backend_is_found_wherever_it_is_in_the_pool(bool closedFirst)
    {
        var inv = Estate(Allow("443"));
        inv.NetworkSecurityGroups.Add(new() { Id = Nsg + "-closed", Name = "nsg-closed", Rules = [] });
        inv.NetworkInterfaces.AddRange([Nic("closed", "10.0.1.4", nsg: Nsg + "-closed"), Nic("open", "10.0.1.5")]);
        var ids = inv.NetworkInterfaces.Select(n => $$$$$$$$$"""{"id":"{{{{{{{{{n.Id}}}}}}}}}/ipConfigurations/ip"}""");
        inv.LoadBalancers.Add(Lb($$$$$$$$$"""{"backendIPConfigurations":[{{{{{{{{{string.Join(",", closedFirst ? ids : ids.Reverse())}}}}}}}}}]}"""));
        var e = Assert.Single(Run(inv).Rows);
        Assert.Equal(("1 of 2 backends · app", inv.NetworkInterfaces[1].Id), (e.Target, e.TargetResourceId));
        Assert.Contains("The path shown is to open", e.Why);
    }

    // ----- 4: Application Gateway WAF mode -----

    private static (ExposureEntry Row, List<Finding> Findings, string Text) Gateway(string gatewayProps, params string[] policies)
    {
        var inv = Estate();
        inv.ApplicationGateways.Add(Map($$$$$$$$$"""{"id":"{{{{{{{{{Rg}}}}}}}}}/Microsoft.Network/applicationGateways/agw","name":"agw","properties":{"frontendIPConfigurations":[{"properties":{"publicIPAddress":{"id":"{{{{{{{{{Pip}}}}}}}}}"}}}],{{{{{{{{{gatewayProps}}}}}}}}}}}""", Mappers.AppGateway));
        inv.AppGatewayWafPolicies.AddRange(policies.Select(p => Map(p, Mappers.AppGatewayWaf)));
        var snap = new Snapshot { Inventory = inv };
        Analyzer.Analyze(snap);
        return (Assert.Single(Run(inv).Rows), snap.Findings.Where(f => f.Code.StartsWith("APPGW")).ToList(), DiagramLayout.WafText(inv.ApplicationGateways[0], inv));
    }

    private static string Policy(string name, string mode, string state = "Enabled") =>
        $$$$$$$$$"""{"id":"/p/{{{{{{{{{name}}}}}}}}}","name":"{{{{{{{{{name}}}}}}}}}","properties":{"policySettings":{"mode":"{{{{{{{{{mode}}}}}}}}}","state":"{{{{{{{{{state}}}}}}}}}"}}}""";

    [Theory]
    [InlineData("Prevention", "Enabled", ExposureRisk.Low, false, "WAF policy waf, prevention mode", null)]
    [InlineData("Detection", "Enabled", ExposureRisk.Medium, false, "WAF policy waf, detection mode", "APPGW-WAF-DETECTION")]
    [InlineData("Prevention", "Disabled", ExposureRisk.Medium, true, "WAF policy waf, turned off", "APPGW-NO-WAF")]
    public void The_policy_mode_sets_the_risk(string mode, string state, ExposureRisk risk, bool unfiltered, string front, string? finding)
    {
        var (row, findings, _) = Gateway("\"httpListeners\":[{}],\"firewallPolicy\":{\"id\":\"/p/WAF\"}", Policy("waf", mode, state));
        Assert.Equal((risk, unfiltered, front), (row.Risk, row.Unfiltered, row.InFront));
        Assert.Equal(finding, findings.SingleOrDefault()?.Code);
    }

    [Fact]
    public void A_policy_that_was_not_read_says_so()
    {
        var (row, findings, text) = Gateway("\"httpListeners\":[{}],\"firewallPolicy\":{\"id\":\"/p/waf\"}");
        Assert.Equal("WAF policy waf, mode not read", row.InFront);
        Assert.Contains("isn't in this snapshot", row.Why);
        Assert.Empty(findings);
        Assert.Equal("WAF policy waf", text);
    }

    [Fact]
    public void A_weaker_policy_on_one_listener_decides()
    {
        const string gateway = "\"firewallPolicy\":{\"id\":\"/p/main\"},\"httpListeners\":[{},{\"properties\":{\"firewallPolicy\":{\"id\":\"/p/site\"}}}]";
        var (row, _, text) = Gateway(gateway, Policy("main", "Prevention"), Policy("site", "Detection"));
        Assert.Equal((ExposureRisk.Medium, "WAF policy site, detection mode on some listeners or paths"), (row.Risk, row.InFront));
        Assert.Equal("WAF policy site (detection)", text);
        // The gateway's own policy doesn't count where every listener has its own.
        (row, _, _) = Gateway("\"firewallPolicy\":{\"id\":\"/p/main\"},\"httpListeners\":[{\"properties\":{\"firewallPolicy\":{\"id\":\"/p/site\"}}}]", Policy("main", "Detection"), Policy("site", "Prevention"));
        Assert.Equal(ExposureRisk.Low, row.Risk);
        // A path rule's policy counts too.
        (row, _, _) = Gateway("\"firewallPolicy\":{\"id\":\"/p/main\"},\"httpListeners\":[{}],\"urlPathMaps\":[{\"properties\":{\"pathRules\":[{\"properties\":{\"firewallPolicy\":{\"id\":\"/p/site\"}}}]}}]",
            Policy("main", "Prevention"), Policy("site", "Prevention", "Disabled"));
        Assert.True(row.Unfiltered);
    }

    // ----- 5: UDP -----

    [Fact]
    public void Udp_ports_are_listed_next_to_tcp_ones()
    {
        var e = Assert.Single(Run(Vm(Allow("161", protocol: "Udp"))).Rows);
        Assert.Equal(("UDP 161", ExposureRisk.Medium, "UDP 161"), (e.Ports, e.Risk, e.Hops[0].Detail));
        Assert.Contains(e.Hops, h => h.Reference == "UDP port 161");

        e = Assert.Single(Run(Vm(Allow("443"), Allow("5000", protocol: "Udp", priority: 110))).Rows);
        Assert.Equal(("443, UDP 5000", "allow-100 (100), allow-110 (110)"), (e.Ports, e.NsgRule));
        // A rule for every protocol isn't listed twice.
        Assert.Equal("443", Assert.Single(Run(Vm(Allow("443", protocol: "*"))).Rows).Ports);
        Assert.Equal("all", Assert.Single(Run(Vm(Allow("*", protocol: "*"))).Rows).Ports);
        e = Assert.Single(Run(Vm(Allow("*", protocol: "Udp"))).Rows);
        Assert.Equal(("all UDP", ExposureRisk.High), (e.Ports, e.Risk));
    }

    [Theory]
    [InlineData("Udp", "Udp", 1)]
    [InlineData("Udp", "Tcp", 0)]
    public void A_udp_load_balancer_rule_needs_a_udp_nsg_rule(string rule, string nsg, int rows)
    {
        var inv = Estate(Allow("53", protocol: nsg));
        inv.ScaleSets.Add(Set());
        inv.LoadBalancers.Add(Lb(ScaleSetPool, $"\"protocol\":\"{rule}\",\"frontendPort\":53,\"backendPort\":53"));
        var found = Run(inv).Rows;
        Assert.Equal(rows, found.Count);
        if (rows == 1) Assert.Equal("53 UDP", found[0].Ports);
    }

    // ----- 6: large public ranges -----

    [Fact]
    public void A_large_public_range_is_listed_with_its_size()
    {
        var e = Assert.Single(Run(Vm(Allow("3389", "20.0.0.0/6"))).Rows);
        Assert.Equal(("3389", ExposureRisk.High), (e.Ports, e.Risk));
        Assert.Contains("RDP is open to any address in 20.0.0.0/6 (about 67 million internet addresses)", e.Why);
        Assert.Equal("Internet, from 20.0.0.0/6", e.Hops[0].Title);
    }

    [Theory]
    [InlineData("20.1.0.0/16")]
    [InlineData("203.0.113.0/24")]   // holds the sample address, but isn't the internet
    [InlineData("10.0.0.0/8")]
    public void A_small_or_private_range_is_not(string source) => Assert.Empty(Run(Vm(Allow("3389", source))).Rows);

    [Fact]
    public void A_range_that_holds_the_sample_address_is_not_called_the_whole_internet()
    {
        Assert.Contains("any address in 200.0.0.0/5", Assert.Single(Run(Vm(Allow("22", "200.0.0.0/5"))).Rows).Why);
        // Both halves together are.
        var e = Assert.Single(Run(Vm(Allow("22", "0.0.0.0/1"), Allow("22", "128.0.0.0/1", priority: 110))).Rows);
        Assert.StartsWith("SSH is open to any internet address", e.Why);
    }

    [Fact]
    public void A_range_only_adds_ports_that_are_not_open_to_everyone_and_respects_denies()
    {
        var rows = Run(Vm(Allow("443"), Allow("443", "20.0.0.0/6", priority: 110), Allow("22", "20.0.0.0/6", priority: 120))).Rows;
        Assert.Equal(["22", "443"], rows.Select(r => r.Ports).Order());
        // One blocked /8 doesn't hide the other three; blocking the whole range does.
        Assert.Single(Run(Vm(Allow("22", "20.0.0.0/8", priority: 90, access: "Deny"), Allow("22", "20.0.0.0/6"))).Rows);
        Assert.Empty(Run(Vm(Allow("22", "20.0.0.0/6", priority: 90, access: "Deny"), Allow("22", "20.0.0.0/6"))).Rows);
    }

    // ----- the query -----

    [Fact]
    public void The_query_reads_scale_set_networking_and_gateway_waf_policies()
    {
        Assert.Contains("'microsoft.compute/virtualmachinescalesets'", DiscoveryService.GraphQuery);
        Assert.Contains("pack('networkProfile', properties.virtualMachineProfile.networkProfile)", DiscoveryService.GraphQuery);
        Assert.Contains("'microsoft.network/applicationgatewaywebapplicationfirewallpolicies'", DiscoveryService.GraphQuery);
    }
}
