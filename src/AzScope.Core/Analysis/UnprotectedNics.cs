using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// VMs (and other NICs) with a public IP of their own and no NSG on the NIC or its subnet. The findings and the
/// diagram both use this, so they always flag the same resources. Reads the snapshot only.
/// </summary>
public static class UnprotectedNics
{
    /// <summary>True when the NIC has a public IP and neither it nor its subnet has an NSG.</summary>
    public static bool PublicWithoutNsg(NetworkIndex index, NetworkInterface nic) => nic.PublicIpIds.Count > 0 && NoNsg(index, nic);

    /// <summary>
    /// True when neither the NIC nor its subnet has an NSG. A NIC whose subnet wasn't read is not flagged, since its
    /// subnet NSG is unknown.
    /// </summary>
    public static bool NoNsg(NetworkIndex index, NetworkInterface nic) =>
        nic.NetworkSecurityGroupId is null && nic.SubnetId is not null
        && index.Subnets.TryGetValue(nic.SubnetId, out var subnet) && subnet.NetworkSecurityGroupId is null;

    /// <summary>One finding per VM (or standalone NIC) with a public IP and no NSG.</summary>
    public static IEnumerable<Finding> Findings(NetworkIndex index)
    {
        var owners = index.Inventory.NetworkInterfaces.Where(n => PublicWithoutNsg(index, n))
            .GroupBy(n => n.VirtualMachineId ?? n.Id, StringComparer.OrdinalIgnoreCase);
        foreach (var g in owners)
        {
            var nic = g.OrderBy(n => n.Id, StringComparer.OrdinalIgnoreCase).First();
            var subnet = index.Subnets[nic.SubnetId!];
            var pipIds = g.SelectMany(n => n.PublicIpIds).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var pips = pipIds.Select(id => index.PublicIps.GetValueOrDefault(id)).ToList();
            var named = pipIds.Select((id, i) => pips[i] is not { } p ? ResourceIds.NameOf(id) : p.IpAddress is { Length: > 0 } ip ? $"{p.Name} ({ip})" : p.Name).ToList();
            bool allStandard = pips.All(p => p?.Sku.Equals("Standard", StringComparison.OrdinalIgnoreCase) == true);
            bool unknown = pips.Any(p => p is null || p.Sku.Length == 0);
            bool isVm = nic.VirtualMachineId is not null;
            var what = isVm ? $"VM {ResourceIds.NameOf(nic.VirtualMachineId!)}" : $"Network interface {nic.Name}";
            var where = $"Public IP {string.Join(", ", named)} is attached to {(g.Count() == 1 ? nic.Name : "its network interfaces")}, and neither the NIC nor {subnet.Name} has an NSG. ";
            var detail = allStandard
                ? where + "A Standard SKU public IP is closed to inbound traffic unless an NSG allows it, so it isn't reachable from the internet today. "
                  + "But nothing filters its traffic, it reaches the internet directly rather than through a firewall, and its protection is a SKU default instead of a rule anyone can review. "
                  + "Add an NSG to the NIC or the subnet, or remove the public IP and use Bastion."
                : where + (unknown ? "The public IP's SKU wasn't read, so it is treated as Basic: " : "Basic SKU public IPs are open to inbound traffic unless an NSG blocks it, so ")
                  + "every port, including RDP and SSH, is open to any internet address. Add an NSG to the NIC or the subnet now, or remove the public IP and use Bastion.";
            yield return new Finding
            {
                Code = "VM-PUBLIC-IP-NO-NSG", Severity = allStandard ? Severity.Medium : Severity.High,
                Title = $"{what} has a public IP and no NSG", Detail = detail, ResourceId = nic.VirtualMachineId ?? nic.Id, Inferred = unknown,
            };
        }
    }
}
