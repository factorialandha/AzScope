using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

public enum ChangeKind { Added, Removed, Changed }

/// <summary>One difference between two snapshots, keyed by resource id.</summary>
public sealed record SnapshotChange(ChangeKind Kind, string Area, string Name, string ResourceId, string Detail, string SubscriptionId)
{
    /// <summary>True for changes that make the estate less safe: a subnet starts bypassing the firewall, or a new high finding.</summary>
    public bool Regression { get; init; }
}

public sealed class SnapshotComparison
{
    public DateTimeOffset BeforeTakenAt { get; init; }
    public DateTimeOffset AfterTakenAt { get; init; }
    public List<SnapshotChange> Changes { get; init; } = [];
    public List<string> Notes { get; init; } = [];

    public int Count(ChangeKind k) => Changes.Count(c => c.Kind == k);
    public string Summary => Changes.Count == 0
        ? "No differences."
        : $"{Count(ChangeKind.Added)} added, {Count(ChangeKind.Removed)} removed, {Count(ChangeKind.Changed)} changed"
          + (Changes.Any(c => c.Regression) ? $", {Changes.Count(c => c.Regression)} to review" : "");
}

/// <summary>
/// Compares two snapshots by resource id (R: "resource ids are kept as the primary key so two snapshots can
/// be diffed"): inventory, resolved paths per subnet, and findings.
/// </summary>
public static class SnapshotDiff
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    private static readonly string[] AreaOrder =
    [
        "Paths", "Findings", "Subscription", "Virtual network", "Subnet", "Peering", "Route table", "NSG", "Firewall",
        "Firewall policy", "IP group", "Virtual hub", "Gateway", "Local network gateway", "Connection",
        "ExpressRoute circuit", "NAT gateway", "Public IP", "Load balancer", "Network interface", "Private DNS zone",
    ];

    public static SnapshotComparison Compare(Snapshot before, Snapshot after)
    {
        var changes = new List<SnapshotChange>();
        var notes = new List<string>();

        var bScope = before.Meta.Scope.Describe(); var aScope = after.Meta.Scope.Describe();
        if (!string.Equals(bScope, aScope, StringComparison.Ordinal) ||
            !before.Meta.Scope.SubscriptionIds.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(after.Meta.Scope.SubscriptionIds))
            notes.Add($"The scans had different scopes ({bScope} vs {aScope}), so some differences are only scope.");
        if (before.Meta.EffectiveStateRequested != after.Meta.EffectiveStateRequested)
            notes.Add("Only one scan read effective routes, so computed and verified paths may differ for that reason alone.");
        if (after.Meta.TakenAt < before.Meta.TakenAt)
            notes.Add("The snapshot you compared against is newer than the one open, so added and removed are reversed in time.");

        ComparePaths(before, after, changes);
        CompareFindings(before, after, changes);
        CompareSubscriptions(before.Inventory, after.Inventory, changes);
        CompareResources(before.Inventory, after.Inventory, changes);

        var order = AreaOrder.Select((a, i) => (a, i)).ToDictionary(x => x.a, x => x.i);
        return new SnapshotComparison
        {
            BeforeTakenAt = before.Meta.TakenAt,
            AfterTakenAt = after.Meta.TakenAt,
            Notes = notes,
            Changes = changes
                .OrderByDescending(c => c.Regression)
                .ThenBy(c => order.GetValueOrDefault(c.Area, 99))
                .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
                .ToList(),
        };
    }

    // ---------- paths ----------

    private static void ComparePaths(Snapshot before, Snapshot after, List<SnapshotChange> changes)
    {
        var old = before.Paths.ToDictionary(p => p.SubnetId, StringComparer.OrdinalIgnoreCase);
        foreach (var p in after.Paths)
        {
            if (!old.TryGetValue(p.SubnetId, out var o)) continue; // a new subnet shows up under Subnet
            var parts = new List<string>();
            if (o.Internet != p.Internet) parts.Add($"internet egress: {Describe(o.Internet)} → {Describe(p.Internet)}");
            if (o.OnPremises != p.OnPremises) parts.Add($"on-premises: {Describe(o.OnPremises)} → {Describe(p.OnPremises)}");
            if (!string.Equals(o.InternetPath.NsgVerdict, p.InternetPath.NsgVerdict, StringComparison.Ordinal) && o.InternetPath.NsgVerdict is not null && p.InternetPath.NsgVerdict is not null)
                parts.Add($"NSG verdict to internet: {o.InternetPath.NsgVerdict} → {p.InternetPath.NsgVerdict}");
            if (o.PolicyCheck != p.PolicyCheck) parts.Add($"policy check: {o.PolicyCheck} → {p.PolicyCheck}");
            var ewOld = o.EastWest.ToDictionary(e => e.RemoteVnetId, StringComparer.OrdinalIgnoreCase);
            foreach (var e in p.EastWest)
                if (ewOld.TryGetValue(e.RemoteVnetId, out var eo) && eo.Route != e.Route)
                    parts.Add($"to {e.RemoteVnetName}: {eo.Route} → {e.Route}");
            if (parts.Count == 0) continue;
            bool regression = p.PolicyCheck == "Bypass" && o.PolicyCheck != "Bypass"
                || p.Internet == InternetEgress.NativeInternet && o.Internet != InternetEgress.NativeInternet;
            changes.Add(new(ChangeKind.Changed, "Paths", p.SubnetName, p.SubnetId, string.Join("; ", parts), p.SubscriptionId) { Regression = regression });
        }
    }

    private static string Describe(InternetEgress e) => e switch
    {
        InternetEgress.NativeInternet => "native internet",
        InternetEgress.NatGateway => "NAT gateway",
        InternetEgress.AzureFirewall => "Azure Firewall",
        InternetEgress.ThirdPartyNva => "third-party NVA",
        InternetEgress.ForcedTunnelVpn => "forced tunnel (VPN)",
        InternetEgress.ForcedTunnelExpressRoute => "forced tunnel (ExpressRoute)",
        InternetEgress.VirtualWanSecuredHub => "Virtual WAN secured hub",
        InternetEgress.ExternalAppliance => "appliance outside scope",
        InternetEgress.Blocked => "blocked",
        InternetEgress.InstancePublicIp => "instance public IP",
        InternetEgress.LoadBalancerOutbound => "load balancer outbound",
        InternetEgress.NoOutbound => "no outbound (private subnet)",
        _ => "unknown",
    };

    private static string Describe(OnPremRoute r) => r switch
    {
        OnPremRoute.ExpressRoute => "ExpressRoute",
        OnPremRoute.SiteToSiteVpn => "site-to-site VPN",
        OnPremRoute.AzureFirewallThenGateway => "Azure Firewall then gateway",
        OnPremRoute.NvaThenGateway => "NVA then gateway",
        OnPremRoute.VirtualWanHub => "Virtual WAN hub",
        OnPremRoute.ExternalAppliance => "appliance outside scope",
        OnPremRoute.NoRoute => "no route",
        OnPremRoute.NoHybridConnectivity => "no hybrid connectivity",
        _ => "unknown",
    };

    // ---------- findings ----------

    private static void CompareFindings(Snapshot before, Snapshot after, List<SnapshotChange> changes)
    {
        static string Key(Finding f) => $"{f.Code}|{f.ResourceId}|{f.Title}".ToLowerInvariant();
        var old = before.Findings.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());
        var now = after.Findings.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());
        foreach (var (k, f) in now)
            if (!old.ContainsKey(k))
                changes.Add(new(ChangeKind.Added, "Findings", f.Title, f.ResourceId, $"New {f.Severity.ToString().ToLowerInvariant()} finding {f.Code}: {f.Detail}", f.SubscriptionId ?? "")
                    { Regression = f.Severity >= Severity.Medium });
        foreach (var (k, f) in old)
            if (!now.ContainsKey(k))
                changes.Add(new(ChangeKind.Removed, "Findings", f.Title, f.ResourceId, $"Resolved {f.Code}", f.SubscriptionId ?? ""));
    }

    // ---------- inventory ----------

    private static void CompareSubscriptions(Inventory before, Inventory after, List<SnapshotChange> changes)
    {
        var old = before.Subscriptions.ToDictionary(s => s.Id, StringComparer.OrdinalIgnoreCase);
        foreach (var s in after.Subscriptions)
        {
            if (!old.Remove(s.Id, out var o)) { changes.Add(new(ChangeKind.Added, "Subscription", s.Name, s.ResourceId, "Now visible", s.Id)); continue; }
            if (o.Coverage != s.Coverage)
                changes.Add(new(ChangeKind.Changed, "Subscription", s.Name, s.ResourceId, $"coverage: {o.Coverage} → {s.Coverage}", s.Id));
        }
        foreach (var o in old.Values) changes.Add(new(ChangeKind.Removed, "Subscription", o.Name, o.ResourceId, "No longer visible", o.Id));
    }

    private static IEnumerable<(string Area, ArmResource R)> Resources(Inventory i)
    {
        foreach (var v in i.VirtualNetworks)
        {
            yield return ("Virtual network", v);
            foreach (var s in v.Subnets) yield return ("Subnet", s);
            foreach (var p in v.Peerings) yield return ("Peering", p);
        }
        foreach (var r in i.RouteTables) yield return ("Route table", r);
        foreach (var r in i.NetworkSecurityGroups) yield return ("NSG", r);
        foreach (var r in i.Firewalls) yield return ("Firewall", r);
        foreach (var r in i.FirewallPolicies) yield return ("Firewall policy", r);
        foreach (var r in i.IpGroups) yield return ("IP group", r);
        foreach (var r in i.VirtualHubs) yield return (r.IsRouteServer ? "Route Server" : "Virtual hub", r);
        foreach (var r in i.Gateways) yield return ("Gateway", r);
        foreach (var r in i.LocalGateways) yield return ("Local network gateway", r);
        foreach (var r in i.Connections) yield return ("Connection", r);
        foreach (var r in i.Circuits) yield return ("ExpressRoute circuit", r);
        foreach (var r in i.NatGateways) yield return ("NAT gateway", r);
        foreach (var r in i.PublicIps) yield return ("Public IP", r);
        foreach (var r in i.LoadBalancers) yield return ("Load balancer", r);
        foreach (var r in i.NetworkInterfaces) yield return ("Network interface", r);
        foreach (var r in i.PrivateDnsZones) yield return ("Private DNS zone", r);
    }

    private static void CompareResources(Inventory before, Inventory after, List<SnapshotChange> changes)
    {
        var old = new Dictionary<string, (string Area, ArmResource R)>(StringComparer.OrdinalIgnoreCase);
        foreach (var x in Resources(before)) old.TryAdd(x.R.Id, x);

        foreach (var (area, r) in Resources(after))
        {
            if (!old.Remove(r.Id, out var o))
            {
                changes.Add(new(ChangeKind.Added, area, r.Name, r.Id, AddedDetail(r), r.SubscriptionId));
                continue;
            }
            var diff = Properties(ToNode(o.R), ToNode(r));
            if (diff.Count == 0) continue;
            bool regression = r is VnetPeering p && p.PeeringState != "Connected" && ((VnetPeering)o.R).PeeringState == "Connected";
            changes.Add(new(ChangeKind.Changed, area, r.Name, r.Id, string.Join("; ", diff), r.SubscriptionId) { Regression = regression });
        }
        foreach (var (area, r) in old.Values)
            changes.Add(new(ChangeKind.Removed, area, r.Name, r.Id, "", r.SubscriptionId));
    }

    private static string AddedDetail(ArmResource r) => r switch
    {
        Subnet s => s.Prefix,
        VirtualNetwork v => string.Join(", ", v.AddressPrefixes),
        VnetPeering p => $"to {ResourceIds.NameOf(p.RemoteVnetId)} ({p.PeeringState})",
        RouteTable t => $"{t.Routes.Count} route{(t.Routes.Count == 1 ? "" : "s")}",
        NetworkSecurityGroup n => $"{n.Rules.Count(x => !x.IsDefault)} rule{(n.Rules.Count(x => !x.IsDefault) == 1 ? "" : "s")}",
        _ => "",
    };

    private static JsonObject ToNode(ArmResource r)
    {
        var node = (JsonObject)JsonSerializer.SerializeToNode(r, r.GetType(), Json)!;
        // Children are compared as resources of their own.
        if (r is VirtualNetwork) { node.Remove("subnets"); node.Remove("peerings"); }
        return node;
    }

    // ipConfigurationCount and serviceLinkCount move with the workloads in a subnet; that is churn, not network configuration.
    private static readonly HashSet<string> Ignored = ["id", "subscriptionId", "resourceGroup", "vnetId", "prefix", "ipConfigurationCount", "serviceLinkCount"];

    /// <summary>Human-readable list of property changes between two JSON objects.</summary>
    private static List<string> Properties(JsonObject a, JsonObject b)
    {
        var result = new List<string>();
        foreach (var key in a.Select(p => p.Key).Union(b.Select(p => p.Key)))
        {
            if (Ignored.Contains(key)) continue;
            var x = a[key]; var y = b[key];
            if (JsonNode.DeepEquals(x, y)) continue;
            var label = Humanise(key);
            if (x is JsonArray xa && y is JsonArray ya && IsNamedList(xa) && IsNamedList(ya))
                result.Add($"{label}: {NamedListDiff(xa, ya)}");
            else if ((x is JsonArray || x is null) && (y is JsonArray || y is null) && (x ?? y) is JsonArray)
                result.Add($"{label}: {ValueListDiff(x as JsonArray, y as JsonArray)}");
            else
                result.Add($"{label}: {Scalar(x)} → {Scalar(y)}");
        }
        return result;
    }

    private static bool IsNamedList(JsonArray a) => a.All(n => n is JsonObject o && o["name"] is JsonValue);

    private static string NamedListDiff(JsonArray before, JsonArray after)
    {
        static Dictionary<string, JsonObject> Map(JsonArray a) =>
            a.OfType<JsonObject>().GroupBy(o => o["name"]!.ToString(), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var o = Map(before); var n = Map(after);
        var parts = new List<string>();
        foreach (var (k, v) in n)
        {
            if (!o.TryGetValue(k, out var ov)) parts.Add($"added {Item(v)}");
            else if (!JsonNode.DeepEquals(ov, v))
            {
                var inner = Properties(ov, v).Where(s => !s.StartsWith("name:", StringComparison.Ordinal)).ToList();
                parts.Add($"changed {k}" + (inner.Count > 0 && inner.Count <= 3 && inner.All(s => s.Length < 90) ? $" ({string.Join(", ", inner)})" : ""));
            }
        }
        foreach (var (k, v) in o) if (!n.ContainsKey(k)) parts.Add($"removed {Item(v)}");
        return string.Join(", ", parts);
    }

    /// <summary>Short description of a list item: routes and NSG rules say what they do.</summary>
    private static string Item(JsonObject o)
    {
        var name = o["name"]!.ToString();
        if (o["addressPrefix"] is JsonValue prefix && o["nextHopType"] is JsonValue hop)
            return $"{name} ({prefix} → {hop}{(o["nextHopIpAddress"] is JsonValue ip ? " " + ip : "")})";
        if (o["priority"] is JsonValue pri && o["access"] is JsonValue access && o["direction"] is JsonValue dir)
            return $"{name} ({dir} {access} {pri})";
        return name;
    }

    private static string ValueListDiff(JsonArray? before, JsonArray? after)
    {
        var o = (before ?? []).Select(Scalar).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var n = (after ?? []).Select(Scalar).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var parts = n.Where(x => !o.Contains(x)).Select(x => "+" + x).Concat(o.Where(x => !n.Contains(x)).Select(x => "−" + x)).ToList();
        return parts.Count > 0 ? string.Join(" ", parts) : "reordered";
    }

    private static string Scalar(JsonNode? n)
    {
        if (n is null) return "none";
        var s = n is JsonValue v && v.TryGetValue<string>(out var str) ? str : n.ToJsonString();
        if (s.StartsWith("/subscriptions/", StringComparison.OrdinalIgnoreCase)) return ResourceIds.NameOf(s);
        return s.Length == 0 ? "empty" : s;
    }

    private static string Humanise(string camel)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < camel.Length; i++)
        {
            var c = camel[i];
            if (char.IsUpper(c) && i > 0 && !char.IsUpper(camel[i - 1])) sb.Append(' ');
            sb.Append(char.ToLowerInvariant(c));
        }
        var text = sb.ToString();
        if (text.EndsWith(" ids", StringComparison.Ordinal)) return text[..^4] + "s";
        return text.EndsWith(" id", StringComparison.Ordinal) ? text[..^3] : text;
    }

    // ---------- CSV ----------

    public static string ToCsv(SnapshotComparison c) => Export.Csv.Table(
        ["Change", "Area", "Name", "Detail", "Review", "ResourceId"],
        c.Changes.Select(x => new[] { x.Kind.ToString(), x.Area, x.Name, x.Detail, x.Regression ? "yes" : "", x.ResourceId }));
}
