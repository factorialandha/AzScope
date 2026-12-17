using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G5: a dual-stack VM's IPv6 public IP is checked against the NSG on its own, with IPv6 sources.</summary>
public class Ipv6ExposureTests
{
    private static List<ExposureEntry> Run(params SecurityRule[] extra)
    {
        var snap = SampleEstate.Create(analyze: false);
        var inv = snap.Inventory;
        inv.EffectiveNsgs.Clear();   // use the configured rules below
        var nic = inv.NetworkInterfaces.Single(n => n.Name == "vm-jump-01-nic");
        var pipId = nic.Id.Replace("networkInterfaces/vm-jump-01-nic", "publicIPAddresses/pip-vm-jump-01-v6");
        inv.PublicIps.Add(new PublicIpAddress { Id = pipId, Name = "pip-vm-jump-01-v6", IpAddress = "2603:1020:1::10", Version = "IPv6", Sku = "Standard", AttachedToId = nic.Id });
        nic.PublicIpIds.Add(pipId);
        nic.PrivateIpAddresses.Add("fd00:10:10:1::10");
        inv.NetworkSecurityGroups.Single(n => n.Name == "nsg-web").Rules.AddRange(extra);
        Analyzer.Analyze(snap);
        return new ExposureAnalyzer(new NetworkIndex(inv)).Run();
    }

    private static SecurityRule Allow(string name, int priority, string source, string port) => new()
    {
        Name = name, Priority = priority, Direction = "Inbound", Access = "Allow", Protocol = "*",
        SourceAddressPrefixes = [source], DestinationAddressPrefixes = ["*"], SourcePortRanges = ["*"], DestinationPortRanges = [port],
    };

    [Fact]
    public void Both_public_ips_of_a_dual_stack_vm_are_listed()
    {
        var all = Run();
        Assert.Contains(all, e => e.Entry == "pip-vm-jump-01");
        var v6 = Assert.Single(all, e => e.Entry == "pip-vm-jump-01-v6");
        Assert.Equal("2603:1020:1::10", v6.PublicIp);
        Assert.Equal("fd00:10:10:1::10", v6.TargetPrefix);
        Assert.Equal("22", v6.Ports);   // allow-ssh-any (source *) admits IPv6 too
    }

    [Fact]
    public void An_ipv4_only_rule_doesnt_open_ipv6_and_an_ipv6_rule_does()
    {
        var all = Run(Allow("rdp-v4", 200, "0.0.0.0/0", "3389"), Allow("web-v6", 210, "::/0", "8080"));
        var v6 = Assert.Single(all, e => e.Entry == "pip-vm-jump-01-v6");
        Assert.Contains("8080", v6.Ports);
        Assert.DoesNotContain("3389", v6.Ports);
    }

    private static List<ExposureEntry> RunLb(string frontendVersion, params SecurityRule[] extra)
    {
        var snap = SampleEstate.Create(analyze: false);
        var inv = snap.Inventory;
        inv.EffectiveNsgs.Clear();
        var nic = inv.NetworkInterfaces.Single(n => n.Name == "vm-jump-01-nic");
        nic.PrivateIpAddresses.Add("fd00:10:10:1::10");
        var lbId = nic.Id.Replace("networkInterfaces/vm-jump-01-nic", "loadBalancers/lb-dual");
        var pipId = nic.Id.Replace("networkInterfaces/vm-jump-01-nic", "publicIPAddresses/pip-lb-" + frontendVersion);
        inv.PublicIps.Add(new PublicIpAddress { Id = pipId, Name = "pip-lb-" + frontendVersion, IpAddress = frontendVersion == "IPv6" ? "2603:1020:1::20" : "20.0.0.20",
            Version = frontendVersion, Sku = "Standard", AttachedToId = lbId });
        inv.LoadBalancers.Add(new LoadBalancer
        {
            Id = lbId, Name = "lb-dual", Sku = "Standard", BackendNicIds = [nic.Id],
            Frontends = [new LoadBalancerFrontend { Name = "fe", PublicIpId = pipId }],
            InboundRules = [new LoadBalancerInboundRule { Name = "web", Protocol = "Tcp", FrontendPort = 8080, BackendPort = 8080, FrontendName = "fe", BackendNicIds = [nic.Id] }],
        });
        inv.NetworkSecurityGroups.Single(n => n.Name == "nsg-web").Rules.AddRange(extra);
        Analyzer.Analyze(snap);
        return new ExposureAnalyzer(new NetworkIndex(inv)).Run().Where(e => e.Kind == ExposureKind.LoadBalancer).ToList();
    }

    [Fact]
    public void An_ipv6_load_balancer_frontend_is_checked_with_an_ipv6_source()
    {
        // Only ::/0 allows 8080: the IPv6 frontend is open through it.
        var v6 = Assert.Single(RunLb("IPv6", Allow("web-v6", 210, "::/0", "8080")));
        Assert.Contains("web-v6", v6.NsgRule);
        // Only 0.0.0.0/0 allows it: the IPv6 frontend is closed. (The IPv4 frontend is open either way in the sample,
        // because snet-web's 0.0.0.0/0 UDR puts every IPv4 address in the VirtualNetwork tag of AllowVnetInBound.)
        Assert.Empty(RunLb("IPv6", Allow("web-v4", 210, "0.0.0.0/0", "8080")));
        Assert.Single(RunLb("IPv4", Allow("web-v4", 210, "0.0.0.0/0", "8080")));
    }

    [Fact]
    public void Mapper_reads_the_ip_version()
    {
        var ip = Mappers.PublicIp(JsonDocument.Parse("""{"id":"x","name":"ip","properties":{"publicIPAddressVersion":"IPv6"}}""").RootElement);
        Assert.True(ip.IsV6);
    }
}
