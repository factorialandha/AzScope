using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G4 DDoS coverage of VNets with public IPs, G6 firewall threat intelligence and IDPS modes.</summary>
public class EdgeProtectionTests
{
    private static Snapshot Sample(Action<Inventory> change)
    {
        var snap = SampleEstate.Create(analyze: false);
        change(snap.Inventory);
        Analyzer.Analyze(snap);
        return snap;
    }

    private static VirtualNetwork Vnet(Inventory inv, string id) => inv.VirtualNetworks.Single(v => v.Id == id);

    [Fact]
    public void Sample_has_no_edge_findings()
    {
        var snap = SampleEstate.Create();
        Assert.DoesNotContain(snap.Findings, f => f.Code is "DDOS-NOT-PROTECTED" or "FW-THREATINTEL-WEAK" or "FW-IDPS-WEAK");
    }

    [Fact]
    public void Vnet_without_plan_and_public_ips_is_flagged_once()
    {
        var snap = Sample(inv => { Vnet(inv, SampleEstate.AppVnet).DdosProtection = false; Vnet(inv, SampleEstate.HubVnet).DdosProtection = true; });
        var f = Assert.Single(snap.Findings, f => f.Code == "DDOS-NOT-PROTECTED");
        Assert.Equal(SampleEstate.AppVnet, f.ResourceId);
        Assert.Equal(Severity.Low, f.Severity);
        Assert.Contains("pip-vm-jump-01 (20.68.14.7)", f.Detail);
    }

    [Fact]
    public void Ip_protection_or_unknown_vnet_state_is_not_flagged()
    {
        var snap = Sample(inv =>
        {
            Vnet(inv, SampleEstate.AppVnet).DdosProtection = false;
            inv.PublicIps.Single(p => p.Name == "pip-vm-jump-01").DdosProtectionMode = "Enabled";
        });
        Assert.DoesNotContain(snap.Findings, f => f.Code == "DDOS-NOT-PROTECTED");
    }

    [Fact]
    public void Ip_with_protection_disabled_is_flagged_in_a_protected_vnet()
    {
        var snap = Sample(inv =>
        {
            Vnet(inv, SampleEstate.HubVnet).DdosProtection = true;
            inv.PublicIps.Single(p => p.Name == "pip-afw-01").DdosProtectionMode = "Disabled";
        });
        var f = Assert.Single(snap.Findings, f => f.Code == "DDOS-NOT-PROTECTED");
        Assert.Equal(SampleEstate.HubVnet, f.ResourceId);
    }

    [Theory]
    [InlineData("Off", Severity.Medium)]
    [InlineData("Alert", Severity.Low)]
    public void Weak_threat_intelligence_is_flagged(string mode, Severity severity)
    {
        var snap = Sample(inv => { foreach (var p in inv.FirewallPolicies) p.ThreatIntelMode = mode; });
        var f = Assert.Single(snap.Findings, f => f.Code == "FW-THREATINTEL-WEAK");
        Assert.Equal(severity, f.Severity);
    }

    [Fact]
    public void Stricter_parent_policy_wins()
    {
        // fwp-prod alerts but its parent fwp-global denies: effective is Deny.
        var snap = Sample(inv => inv.FirewallPolicies.Single(p => p.Name == "fwp-prod").ThreatIntelMode = "Off");
        Assert.DoesNotContain(snap.Findings, f => f.Code == "FW-THREATINTEL-WEAK");
    }

    [Fact]
    public void Premium_policy_with_idps_off_is_flagged_and_unread_mode_is_not()
    {
        var snap = Sample(inv => { foreach (var p in inv.FirewallPolicies) p.IntrusionDetectionMode = "Off"; });
        var f = Assert.Single(snap.Findings, f => f.Code == "FW-IDPS-WEAK");
        Assert.Equal(Severity.Medium, f.Severity);

        snap = Sample(inv => { foreach (var p in inv.FirewallPolicies) p.IntrusionDetectionMode = null; });
        Assert.DoesNotContain(snap.Findings, f => f.Code == "FW-IDPS-WEAK");

        snap = Sample(inv => { foreach (var p in inv.FirewallPolicies) { p.IntrusionDetectionMode = "Off"; p.SkuTier = "Standard"; } });
        Assert.DoesNotContain(snap.Findings, f => f.Code == "FW-IDPS-WEAK");
    }

    [Fact]
    public void Mappers_read_ddos_and_idps()
    {
        var vnet = Mappers.Vnet(JsonDocument.Parse("""
            {"id":"/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v","name":"v",
             "properties":{"addressSpace":{"addressPrefixes":["10.0.0.0/16"]},"enableDdosProtection":true,
             "ddosProtectionPlan":{"id":"/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/ddosProtectionPlans/p"}}}
            """).RootElement);
        Assert.True(vnet.DdosProtection);
        Assert.EndsWith("/ddosProtectionPlans/p", vnet.DdosPlanId);

        var ip = Mappers.PublicIp(JsonDocument.Parse("""{"id":"x","name":"ip","properties":{"ddosSettings":{"protectionMode":"Enabled"}}}""").RootElement);
        Assert.Equal("Enabled", ip.DdosProtectionMode);

        var pol = Mappers.Policy(JsonDocument.Parse("""{"id":"x","name":"p","properties":{"sku":{"tier":"Premium"}}}""").RootElement);
        Assert.Equal("Off", pol.IntrusionDetectionMode);
        pol = Mappers.Policy(JsonDocument.Parse("""{"id":"x","name":"p","properties":{"sku":{"tier":"Premium"},"intrusionDetection":{"mode":"Deny"}}}""").RootElement);
        Assert.Equal("Deny", pol.IntrusionDetectionMode);
    }
}
