using System.Text.Json;
using System.Text.Json.Serialization;

namespace AzScope.Core.Model;

/// <summary>One scan: who ran it, what it saw, and what the analysis concluded.</summary>
public sealed class Snapshot
{
    public const int SchemaVersion = 1;

    public SnapshotMeta Meta { get; set; } = new();
    public Inventory Inventory { get; set; } = new();
    public List<SubnetPaths> Paths { get; set; } = [];
    public List<Finding> Findings { get; set; } = [];
    /// <summary>
    /// Where the user dragged diagram shapes to, as offsets from the automatic layout, keyed by diagram shape id.
    /// Every renderer and export applies them, so a tidied diagram stays tidy. Null when nothing was moved.
    /// </summary>
    public Dictionary<string, ShapeOffset>? DiagramOffsets { get; set; }
    /// <summary>
    /// Identity data in a snapshot saved before identity was split out (v0.1.3 to v0.1.4 kept it under "access").
    /// Only ever read: <see cref="TakeIdentity"/> moves it into an <see cref="IdentitySnapshot"/>, and a network
    /// snapshot is never saved with it. Identity lives in its own <see cref="IdentitySnapshot"/> and file.
    /// </summary>
    [JsonPropertyName("access")]
    public Access.AccessReport? LegacyAccess { get; set; }

    /// <summary>Moves identity data saved inside an older network snapshot out into its own object. Null when there is none.</summary>
    public IdentitySnapshot? TakeIdentity()
    {
        var identity = IdentitySnapshot.FromLegacy(this);
        LegacyAccess = null;
        return identity;
    }

    internal static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    /// <summary>The network snapshot as JSON. It never carries identity data, even one opened from an older file.</summary>
    public string ToJson()
    {
        if (LegacyAccess is null) return JsonSerializer.Serialize(this, Json);
        var node = (System.Text.Json.Nodes.JsonObject)JsonSerializer.SerializeToNode(this, Json)!;
        node.Remove("access");
        return node.ToJsonString(Json);
    }

    public static Snapshot FromJson(string json)
    {
        if (IdentitySnapshot.IsIdentityJson(json))
            throw new InvalidDataException("This is an identity snapshot, not a network one. Open it in the Identity section (or azscope identity report).");
        return JsonSerializer.Deserialize<Snapshot>(json, Json) ?? throw new InvalidDataException("Empty snapshot file.");
    }

    /// <param name="encrypt">Opt-in: encrypt with Windows DPAPI for the current user (P1-6).</param>
    public Task SaveAsync(string path, CancellationToken ct = default) => SaveAsync(path, encrypt: false, ct);

    public async Task SaveAsync(string path, bool encrypt, CancellationToken ct = default) =>
        await SnapshotProtection.WriteAsync(path, ToJson(), encrypt, ct);

    /// <summary>Opens a plain or encrypted snapshot.</summary>
    public static async Task<Snapshot> LoadAsync(string path, CancellationToken ct = default) =>
        FromJson(await SnapshotProtection.ReadAsync(path, ct));
}

/// <summary>How far a diagram shape was dragged from where the layout put it.</summary>
public sealed class ShapeOffset
{
    public double Dx { get; set; }
    public double Dy { get; set; }
}

public sealed class SnapshotMeta
{
    public int Schema { get; set; } = Snapshot.SchemaVersion;
    public string Tool { get; set; } = "AzScope";
    public string ToolVersion { get; set; } = typeof(Snapshot).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
    public DateTimeOffset TakenAt { get; set; } = DateTimeOffset.UtcNow;
    public string ScannedBy { get; set; } = "";
    public string AuthMethod { get; set; } = "";
    public List<string> TenantIds { get; set; } = [];
    public ScanScope Scope { get; set; } = new();
    public Dictionary<string, string> ApiVersions { get; set; } = [];
    public bool EffectiveStateRequested { get; set; }
    public List<string> Warnings { get; set; } = [];
    public bool IsSample { get; set; }
    /// <summary>A redacted copy for sharing (<see cref="Export.SnapshotRedactor"/>). Every output says so.</summary>
    public bool Redacted { get; set; }
    public const string RedactedLabel = "Redacted copy: names and addresses replaced";
    /// <summary>Resources re-read from ARM after the scan (P1-5), with when. Everything else is as of TakenAt.</summary>
    public Dictionary<string, DateTimeOffset> Refreshed { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class ScanScope
{
    /// <summary>Set when the scan was limited to one subscription (R-SUB-1).</summary>
    public string? SingleSubscriptionId { get; set; }
    public string? SingleSubscriptionName { get; set; }
    public List<string> SubscriptionIds { get; set; } = [];
    public bool FollowedReferences { get; set; }

    [JsonIgnore]
    public bool IsSingleSubscription => SingleSubscriptionId is not null;

    public string Describe(int totalSubscriptions = 0) => IsSingleSubscription
        ? $"Scope: {SingleSubscriptionName ?? SingleSubscriptionId} only"
        : $"Scope: {SubscriptionIds.Count} subscription{(SubscriptionIds.Count == 1 ? "" : "s")}";
}

public enum PathKind { Internet, OnPremises, EastWest }

public enum InternetEgress
{
    Unknown,
    NativeInternet,
    NatGateway,
    AzureFirewall,
    ThirdPartyNva,
    ForcedTunnelVpn,
    ForcedTunnelExpressRoute,
    VirtualWanSecuredHub,
    ExternalAppliance,
    Blocked,
    /// <summary>Every NIC in the subnet has its own public IP, used for outbound.</summary>
    InstancePublicIp,
    /// <summary>Outbound SNAT through a public load balancer's outbound or load-balancing rules.</summary>
    LoadBalancerOutbound,
    /// <summary>Private subnet (default outbound access off) with no NAT gateway, public IP or load balancer outbound.</summary>
    NoOutbound,
}

public enum OnPremRoute
{
    Unknown,
    NoRoute,
    ExpressRoute,
    SiteToSiteVpn,
    AzureFirewallThenGateway,
    NvaThenGateway,
    VirtualWanHub,
    ExternalAppliance,
    NoHybridConnectivity,
}

public enum EastWestRoute { DirectPeering, ViaAzureFirewall, ViaNva, ViaVirtualWanHub, NoRoute, PeeringNotConnected }

/// <summary>Resolved paths for one subnet, with the route that decided each one.</summary>
public sealed class SubnetPaths
{
    public string SubnetId { get; set; } = "";
    public string SubnetName { get; set; } = "";
    public string VnetId { get; set; } = "";
    public string SubscriptionId { get; set; } = "";
    public string Prefix { get; set; } = "";

    public InternetEgress Internet { get; set; }
    public ResolvedPath InternetPath { get; set; } = new();

    public OnPremRoute OnPremises { get; set; }
    public ResolvedPath OnPremisesPath { get; set; } = new();

    public List<EastWestPath> EastWest { get; set; } = [];

    /// <summary>True when routes came from the NIC effective route table rather than being computed.</summary>
    public bool Verified { get; set; }
    /// <summary>Result of the "spokes egress via a firewall" policy check: Ok, Bypass, NotApplicable.</summary>
    public string PolicyCheck { get; set; } = "NotApplicable";
    public string PolicyNote { get; set; } = "";
    public string? SampleNicId { get; set; }
    public List<ComputedRoute> RouteTable { get; set; } = [];
    /// <summary>
    /// The internet path rests on the system 0.0.0.0/0 route, but a BGP gateway propagates routes to this subnet and
    /// its learned routes weren't read, so on-premises could advertise a default route that forces traffic there.
    /// </summary>
    public bool PossibleBgpDefault { get; set; }
    /// <summary>Paths to Azure PaaS that don't follow the subnet's internet path: service endpoints and private endpoints.</summary>
    public List<PaasPath> PaasPaths { get; set; } = [];
}

public enum PaasKind { ServiceEndpoint, PrivateEndpoint }

public sealed class PaasPath
{
    public PaasKind Kind { get; set; }
    /// <summary>Service name (Microsoft.Storage) or private endpoint name.</summary>
    public string Name { get; set; } = "";
    /// <summary>The private endpoint's id and IP, when Kind is PrivateEndpoint.</summary>
    public string? EndpointId { get; set; }
    public string? Address { get; set; }
    public string? EndpointVnetId { get; set; }
    /// <summary>True when the subnet's other traffic is inspected but this path skips the firewall or NVA.</summary>
    public bool BypassesInspection { get; set; }
    public string Summary { get; set; } = "";
}

public sealed class ResolvedPath
{
    public PathKind Kind { get; set; }
    public string Summary { get; set; } = "";
    public List<PathHop> Hops { get; set; } = [];
    public ComputedRoute? DecidingRoute { get; set; }
    public string? NsgVerdict { get; set; }
    public bool PartlyOutsideScope { get; set; }
    /// <summary>The node id the path ends at in the diagram (Internet, OnPremises, a VNet id).</summary>
    public string? TargetNodeId { get; set; }
}

public sealed class PathHop
{
    public string NodeId { get; set; } = "";
    public string Label { get; set; } = "";
    public string Detail { get; set; } = "";
    public bool External { get; set; }
}

public sealed class EastWestPath
{
    public string RemoteVnetId { get; set; } = "";
    public string RemoteVnetName { get; set; } = "";
    public EastWestRoute Route { get; set; }
    public string? ViaNodeId { get; set; }
    public string Summary { get; set; } = "";
    public bool PartlyOutsideScope { get; set; }
    /// <summary>The appliance forwards into a VNet whose peering to the appliance's VNet refuses forwarded traffic.</summary>
    public bool ForwardingBlocked { get; set; }
}

public sealed class ComputedRoute
{
    public string Source { get; set; } = "";             // Default, User, VirtualNetworkGateway
    public string AddressPrefix { get; set; } = "";
    public string NextHopType { get; set; } = "";
    public string? NextHopIp { get; set; }
    public string State { get; set; } = "Active";
    public string? Note { get; set; }
    public string? RouteName { get; set; }
    /// <summary>Resource that contributed the route: route table, gateway or peering.</summary>
    public string? OriginId { get; set; }
}

public enum Severity { Info, Low, Medium, High }

public sealed class Finding
{
    // An older snapshot can hold "detail": null or "resourceId": null; reading null back as "" keeps every search,
    // grid and export that does text work on these fields from throwing.
    public string Code { get; set => field = value ?? ""; } = "";
    public Severity Severity { get; set; }
    public string Title { get; set => field = value ?? ""; } = "";
    public string Detail { get; set => field = value ?? ""; } = "";
    public string ResourceId { get; set => field = value ?? ""; } = "";
    public string? SubscriptionId { get; set; }
    /// <summary>True when the finding is inferred from configuration rather than observed; read it as "verify this", not as an alarm.</summary>
    public bool Inferred { get; set; }
}
