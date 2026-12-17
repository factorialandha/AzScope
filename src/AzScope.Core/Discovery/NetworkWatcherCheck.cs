using System.Text.Json;
using AzScope.Core.Model;

namespace AzScope.Core.Discovery;

/// <summary>What Network Watcher answered for one flow from one VM's NIC.</summary>
public sealed class PointCheckResult
{
    public string NicName { get; set; } = "";
    public string? NextHopType { get; set; }
    public string? NextHopIp { get; set; }
    public string? RouteTableId { get; set; }
    /// <summary>Allow or Deny, from IP flow verify; null when it wasn't run (ICMP or Any) or failed.</summary>
    public string? Access { get; set; }
    public string? RuleName { get; set; }
    /// <summary>Why something wasn't checked: no Network Watcher in the region, a missing permission, a stopped VM.</summary>
    public List<string> Notes { get; } = [];

    public string Text
    {
        get
        {
            var parts = new List<string>();
            if (NextHopType is not null)
                parts.Add($"next hop {NextHopType}{(NextHopIp is { Length: > 0 } ip && ip != "None" ? $" {ip}" : "")}" +
                          (RouteTableId is not { Length: > 0 } rt ? "" : rt.Equals("System Route", StringComparison.OrdinalIgnoreCase) ? " (system route)" : $" (route table {ResourceIds.NameOf(rt)})"));
            if (Access is not null) parts.Add($"the VM's outbound rules {Access.ToLowerInvariant()} it{(RuleName is { Length: > 0 } r ? $" by {r}" : "")}");
            var head = parts.Count > 0 ? $"Network Watcher, from {NicName}: {string.Join("; ", parts)}" : $"Network Watcher, from {NicName}: no answer";
            return Notes.Count == 0 ? head : $"{head}. {string.Join(" ", Notes)}";
        }
    }
}

/// <summary>
/// G16: asks Network Watcher what Azure itself does with one flow from a running VM: the next hop (nextHop) and
/// whether the NSGs let it out (ipFlowVerify). Both are read-only diagnostics that need a running VM and the
/// Network Watcher in its region; nothing is installed or changed. Only run when the user asks, from Reachability.
/// </summary>
public sealed class NetworkWatcherCheck(ArmClient arm)
{
    public static string WatchersPath(string subscriptionId) =>
        $"/subscriptions/{subscriptionId}/providers/Microsoft.Network/networkWatchers?api-version={ApiVersions.Network}";

    /// <summary>
    /// The VM NIC to ask from and the source IP to send. Azure needs the NIC's own private IP, so a typed source IP that
    /// isn't on any VM NIC in the subnet is replaced by the first NIC's IP, with a note saying so.
    /// </summary>
    public static (NetworkInterface? Nic, string SourceIp, string? Note) PickSource(IEnumerable<NetworkInterface> nics, string? typedIp)
    {
        var vmNics = nics.Where(n => n.VirtualMachineId is not null && n.PrivateEndpointId is null)
            .OrderBy(n => n.Name, StringComparer.OrdinalIgnoreCase).ToList();
        if (typedIp is { Length: > 0 } ip && vmNics.FirstOrDefault(n => n.PrivateIpAddresses.Contains(ip) || n.PrivateIpAddress == ip) is { } match)
            return (match, ip, null);
        var nic = vmNics.FirstOrDefault();
        if (nic is null) return (null, "", null);
        var own = nic.PrivateIpAddress ?? nic.PrivateIpAddresses.FirstOrDefault() ?? "";
        return (nic, own, typedIp is { Length: > 0 } t
            ? $"{t} isn't on a VM in the source subnet, so Azure was asked from {nic.Name} ({own}) instead."
            : null);
    }

    public async Task<PointCheckResult> RunAsync(NetworkInterface nic, string sourceIp, string destinationIp, string protocol, int port, CancellationToken ct = default)
    {
        var result = new PointCheckResult { NicName = nic.Name };
        if (nic.VirtualMachineId is not { } vm) { result.Notes.Add("The NIC isn't attached to a VM, which Network Watcher needs."); return result; }
        var sub = ResourceIds.SubscriptionOf(nic.Id);
        string? watcher;
        try
        {
            var watchers = await arm.GetAllAsync(WatchersPath(sub), ct: ct);
            watcher = watchers.Where(w => string.Equals(w.GetProperty("location").GetString(), nic.Location, StringComparison.OrdinalIgnoreCase))
                .Select(w => w.GetProperty("id").GetString()).FirstOrDefault();
        }
        catch (ArmException ex) { result.Notes.Add($"Network Watchers couldn't be listed: {ex.Message}"); return result; }
        if (watcher is null) { result.Notes.Add($"There's no Network Watcher in {nic.Location} in this subscription, so Azure can't be asked."); return result; }

        try
        {
            using var hop = await arm.PostLongRunningAsync($"{watcher}/nextHop?api-version={ApiVersions.Network}", ct: ct, timeout: TimeSpan.FromMinutes(2), body: new
            {
                targetResourceId = vm, sourceIPAddress = sourceIp, destinationIPAddress = destinationIp, targetNicResourceId = nic.Id,
            });
            var r = hop.RootElement;
            result.NextHopType = Str(r, "nextHopType");
            result.NextHopIp = Str(r, "nextHopIpAddress");
            result.RouteTableId = Str(r, "routeTableId");
        }
        catch (ArmException ex) { result.Notes.Add(ex.IsForbidden ? "Next hop needs Microsoft.Network/networkWatchers/nextHop/action (in the Network Effective State Reader role)." : $"Next hop failed: {ex.Message}"); }
        catch (TimeoutException) { result.Notes.Add("Next hop timed out."); }

        if (protocol.Equals("TCP", StringComparison.OrdinalIgnoreCase) || protocol.Equals("UDP", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                using var flow = await arm.PostLongRunningAsync($"{watcher}/ipFlowVerify?api-version={ApiVersions.Network}", ct: ct, timeout: TimeSpan.FromMinutes(2), body: new
                {
                    targetResourceId = vm, direction = "Outbound", protocol = protocol.ToUpperInvariant(), localPort = "*", remotePort = port.ToString(),
                    localIPAddress = sourceIp, remoteIPAddress = destinationIp, targetNicResourceId = nic.Id,
                });
                result.Access = Str(flow.RootElement, "access");
                result.RuleName = Str(flow.RootElement, "ruleName");
            }
            catch (ArmException ex) { result.Notes.Add(ex.IsForbidden ? "IP flow verify needs Microsoft.Network/networkWatchers/ipFlowVerify/action (in the Network Effective State Reader role)." : $"IP flow verify failed: {ex.Message}"); }
            catch (TimeoutException) { result.Notes.Add("IP flow verify timed out."); }
        }
        else result.Notes.Add("IP flow verify only checks TCP and UDP.");
        return result;
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
