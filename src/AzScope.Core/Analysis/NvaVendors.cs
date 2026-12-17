using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// G24: names the product a third-party network virtual appliance runs, from its VM's marketplace plan or image
/// publisher. A hint only: a custom image or an unknown publisher gives no name, never a guess.
/// </summary>
public static class NvaVendors
{
    private static readonly Dictionary<string, string> Publishers = new(StringComparer.OrdinalIgnoreCase)
    {
        ["paloaltonetworks"] = "Palo Alto Networks VM-Series",
        ["fortinet"] = "Fortinet FortiGate",
        ["checkpoint"] = "Check Point CloudGuard",
        ["cisco"] = "Cisco",
        ["barracudanetworks"] = "Barracuda CloudGen Firewall",
        ["f5-networks"] = "F5 BIG-IP",
        ["sophos"] = "Sophos Firewall",
        ["juniper-networks"] = "Juniper vSRX",
        ["netgate"] = "Netgate pfSense",
        ["citrix"] = "Citrix NetScaler",
        ["arubanetworks"] = "HPE Aruba EdgeConnect",
        ["silver-peak-systems"] = "HPE Aruba EdgeConnect",
        ["versanetworks"] = "Versa",
        ["vmware-inc"] = "VMware SD-WAN",
        ["aviatrix-systems"] = "Aviatrix",
        ["forcepoint-llc"] = "Forcepoint",
        ["watchguard-technologies"] = "WatchGuard Firebox",
        ["sonicwall-inc"] = "SonicWall",
        ["kemptech"] = "Kemp LoadMaster",
        ["a10networks"] = "A10 Networks",
        ["zscaler"] = "Zscaler",
        ["netskope"] = "Netskope",
    };

    /// <summary>Publishers with several products: the plan product or image offer (by prefix) names the one it runs.</summary>
    private static readonly (string Publisher, string OfferPrefix, string Name)[] Offers =
    [
        ("cisco", "cisco-asav", "Cisco ASAv"),
        ("cisco", "cisco-ftdv", "Cisco Secure Firewall Threat Defense Virtual"),
        ("cisco", "cisco-c8000v", "Cisco Catalyst 8000V"),
        ("cisco", "cisco-csr-1000v", "Cisco CSR 1000v"),
        ("cisco", "cisco-meraki-vmx", "Cisco Meraki vMX"),
        ("citrix", "netscalervpx", "Citrix NetScaler ADC VPX"),
        ("citrix", "netscaler-sd-wan", "Citrix SD-WAN"),
    ];

    /// <summary>The product name, or null when the VM's plan and image don't say.</summary>
    public static string? Of(VirtualMachine vm)
    {
        foreach (var (publisher, offer) in new[] { (vm.PlanPublisher, vm.PlanProduct), (vm.ImagePublisher, vm.ImageOffer) })
            if (publisher.Length > 0 && offer.Length > 0 && Offers.FirstOrDefault(o => o.Publisher.Equals(publisher, StringComparison.OrdinalIgnoreCase)
                    && offer.StartsWith(o.OfferPrefix, StringComparison.OrdinalIgnoreCase)) is { Name: { } specific })
                return specific;
        foreach (var publisher in new[] { vm.PlanPublisher, vm.ImagePublisher })
            if (publisher.Length > 0 && Publishers.TryGetValue(publisher, out var name) && name.Length > 0)
                return name;
        return null;
    }

    /// <summary>The product the VM behind a NIC runs, or null.</summary>
    public static string? OfNic(NetworkIndex index, string nicId) =>
        index.Nics.GetValueOrDefault(nicId)?.VirtualMachineId is { } vmId && index.Vms.GetValueOrDefault(vmId) is { } vm ? Of(vm) : null;

    /// <summary>The products behind a load balancer's backend NICs, joined, or null.</summary>
    public static string? OfLoadBalancer(NetworkIndex index, string lbId)
    {
        var lb = index.Inventory.LoadBalancers.FirstOrDefault(l => l.Id.Equals(lbId, StringComparison.OrdinalIgnoreCase));
        if (lb is null) return null;
        var names = lb.BackendNicIds.Select(n => OfNic(index, n)).OfType<string>().Distinct().Order().ToList();
        return names.Count == 0 ? null : string.Join(", ", names);
    }

    /// <summary>The product behind an IP owner that is an NVA or a load-balanced NVA pool, or null.</summary>
    public static string? OfOwner(NetworkIndex index, IpOwner owner) => owner.Kind switch
    {
        IpOwnerKind.Nva => OfNic(index, owner.Id),
        IpOwnerKind.LoadBalancedNva => OfLoadBalancer(index, owner.Id),
        _ => null,
    };
}
