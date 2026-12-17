using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G24: the product a third-party NVA runs, from its VM's marketplace plan or image.</summary>
public class NvaVendorTests
{
    private static readonly string NvaVm = $"/subscriptions/{SampleEstate.SubConn}/resourceGroups/rg-hub-uks/providers/Microsoft.Compute/virtualMachines/vm-nva-01";
    private static readonly string NvaNic = $"/subscriptions/{SampleEstate.SubConn}/resourceGroups/rg-hub-uks/providers/Microsoft.Network/networkInterfaces/vm-nva-01-nic";

    /// <summary>The sample with its Azure Firewall swapped for a VM appliance on the same IP.</summary>
    private static Snapshot WithNva(VirtualMachine? vm)
    {
        var snap = SampleEstate.Create(analyze: false);
        var inv = snap.Inventory;
        inv.Firewalls.Clear();
        inv.NetworkInterfaces.Add(new()
        {
            Id = NvaNic, Name = "vm-nva-01-nic", SubnetId = $"{SampleEstate.HubVnet}/subnets/AzureFirewallSubnet", PrivateIpAddress = "10.0.1.4",
            PrivateIpAddresses = ["10.0.1.4"], EnableIpForwarding = true, VirtualMachineId = NvaVm,
        });
        if (vm is not null) inv.VirtualMachines.Add(vm);
        Analyzer.Analyze(snap);
        return snap;
    }

    private static SubnetPaths Web(Snapshot s) => s.Paths.Single(p => p.SubnetId == $"{SampleEstate.AppVnet}/subnets/snet-web");

    [Fact]
    public void The_marketplace_plan_names_the_appliance_on_the_egress_path()
    {
        var snap = WithNva(new() { Id = NvaVm, Name = "vm-nva-01", PlanPublisher = "paloaltonetworks", PlanProduct = "vmseries-flex", ImagePublisher = "paloaltonetworks" });
        var web = Web(snap);
        Assert.Equal(InternetEgress.ThirdPartyNva, web.Internet);
        Assert.Equal("Third-party NVA vm-nva-01-nic (Palo Alto Networks VM-Series)", web.InternetPath.Summary);
        Assert.Contains(web.InternetPath.Hops, h => h.Detail.EndsWith("· Palo Alto Networks VM-Series; its rules live in the appliance, outside Azure"));
    }

    [Fact]
    public void A_custom_image_or_unknown_publisher_names_nothing()
    {
        Assert.Equal("Third-party NVA vm-nva-01-nic", Web(WithNva(new() { Id = NvaVm, Name = "vm-nva-01" })).InternetPath.Summary);
        Assert.Equal("Third-party NVA vm-nva-01-nic", Web(WithNva(new() { Id = NvaVm, Name = "vm-nva-01", ImagePublisher = "canonical" })).InternetPath.Summary);
        Assert.Equal("Third-party NVA vm-nva-01-nic", Web(WithNva(null)).InternetPath.Summary);
    }

    [Fact]
    public void The_image_publisher_is_used_when_there_is_no_plan()
    {
        Assert.Equal("Fortinet FortiGate", NvaVendors.Of(new() { ImagePublisher = "Fortinet", ImageOffer = "fortinet_fortigate-vm_v5" }));
    }

    [Theory]
    [InlineData("""{"imageReference":{"publisher":"checkpoint","offer":"check-point-cg-r8110","sku":"sg-byol"},"plan":{"publisher":"checkpoint","product":"check-point-cg-r8110"}}""", "")]
    [InlineData("""{"storageProfile":{"imageReference":{"publisher":"checkpoint","offer":"check-point-cg-r8110","sku":"sg-byol"}}}""", ""","plan":{"publisher":"checkpoint","product":"check-point-cg-r8110"}""")]
    public void Vms_map_from_the_slim_graph_row_and_a_full_arm_body(string props, string extra)
    {
        using var doc = JsonDocument.Parse($$"""{"id":"{{NvaVm}}","name":"vm-nva-01","type":"microsoft.compute/virtualmachines","location":"uksouth","properties":{{props}}{{extra}}}""");
        var vm = Mappers.VirtualMachine(doc.RootElement);
        Assert.Equal(("checkpoint", "check-point-cg-r8110", "sg-byol"), (vm.ImagePublisher, vm.ImageOffer, vm.ImageSku));
        Assert.Equal(("checkpoint", "check-point-cg-r8110"), (vm.PlanPublisher, vm.PlanProduct));
        Assert.Equal("Check Point CloudGuard", NvaVendors.Of(vm));
    }

    [Fact]
    public void The_graph_query_keeps_only_the_vm_image_and_plan()
    {
        Assert.Contains("microsoft.compute/virtualmachines", DiscoveryService.GraphQuery);
        Assert.Contains("pack('imageReference', properties.storageProfile.imageReference, 'plan', plan)", DiscoveryService.GraphQuery);
    }

    [Theory]
    [InlineData("cisco", "cisco-asav", "", "", "Cisco ASAv")]
    [InlineData("", "", "cisco", "cisco-c8000v", "Cisco Catalyst 8000V")]
    [InlineData("cisco", "cisco-something-new", "", "", "Cisco")]
    [InlineData("citrix", "netscalervpx-130", "", "", "Citrix NetScaler ADC VPX")]
    public void Publishers_with_several_products_are_named_by_offer(string planPub, string planProduct, string imgPub, string imgOffer, string expected) =>
        Assert.Equal(expected, NvaVendors.Of(new VirtualMachine { PlanPublisher = planPub, PlanProduct = planProduct, ImagePublisher = imgPub, ImageOffer = imgOffer }));
}
