using System.Collections.Concurrent;

namespace AzScope.Core.Export;

/// <summary>
/// AzScope's own diagram icons (96 px PNG, drawn from the SVG sources in assets/diagram-icons), embedded in the
/// Core assembly. They are original to this project and MIT licensed like the rest of it.
/// </summary>
public static class Icons
{
    private static readonly ConcurrentDictionary<string, byte[]?> Cache = new();

    public static readonly string[] Keys =
    [
        "vnet", "subnet", "firewall", "vnet-gateway", "expressroute", "nat", "public-ip", "vwan-hub", "route-table", "nsg",
        "local-gateway", "connection", "nic", "subscription", "private-dns", "firewall-policy", "on-premises", "load-balancer",
        "bastion", "private-endpoint", "internet", "app-gateway", "vm",
    ];

    public static byte[]? Png(string key) => Cache.GetOrAdd(key, k =>
    {
        using var s = typeof(Icons).Assembly.GetManifestResourceStream($"icons/{k}.png");
        if (s is null) return null;
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    });

    public static string? DataUri(string key) => Png(key) is { } b ? "data:image/png;base64," + Convert.ToBase64String(b) : null;

    /// <summary>The matching shape in draw.io's built-in Azure library.</summary>
    public static string DrawioImage(string key) => key switch
    {
        "vnet" => "img/lib/azure2/networking/Virtual_Networks.svg",
        "subnet" => "img/lib/azure2/networking/Subnet.svg",
        "firewall" => "img/lib/azure2/networking/Firewalls.svg",
        "vnet-gateway" => "img/lib/azure2/networking/Virtual_Network_Gateways.svg",
        "expressroute" => "img/lib/azure2/networking/ExpressRoute_Circuits.svg",
        "nat" => "img/lib/azure2/networking/NAT.svg",
        "public-ip" => "img/lib/azure2/networking/Public_IP_Addresses.svg",
        "vwan-hub" => "img/lib/azure2/networking/Virtual_WAN_Hub.svg",
        "route-table" => "img/lib/azure2/networking/Route_Tables.svg",
        "nsg" => "img/lib/azure2/networking/Network_Security_Groups.svg",
        "local-gateway" => "img/lib/azure2/networking/Local_Network_Gateways.svg",
        "connection" => "img/lib/azure2/networking/Connections.svg",
        "nic" => "img/lib/azure2/networking/Network_Interfaces.svg",
        "subscription" => "img/lib/azure2/general/Subscriptions.svg",
        "on-premises" => "img/lib/azure2/general/Server_Farm.svg",
        "load-balancer" => "img/lib/azure2/networking/Load_Balancers.svg",
        "app-gateway" => "img/lib/azure2/networking/Application_Gateways.svg",
        "internet" => "img/lib/azure2/networking/Front_Doors.svg",
        "vm" => "img/lib/azure2/compute/Virtual_Machine.svg",
        "private-endpoint" => "img/lib/azure2/networking/Private_Endpoint.svg",
        _ => "img/lib/azure2/networking/Virtual_Networks.svg",
    };
}

/// <summary>Colours for exported diagrams (light paper). The app uses its own theme tokens.</summary>
public static class ExportPalette
{
    public const string Text = "#18181B", Text2 = "#52525B", Border = "#D4D4D8", Muted = "#F4F4F5", Panel = "#FFFFFF";
    public const string Internet = "#C2410C", OnPrem = "#1D4ED8", EastWest = "#0F766E", Peering = "#71717A", Inbound = "#7C3AED";
    public const string Warn = "#A16207", WarnSoft = "#FEFCE8";
    public const string Font = "Segoe UI";

    public static string For(Layout.DiagramLayer l) => l switch
    {
        Layout.DiagramLayer.Internet => Internet,
        Layout.DiagramLayer.OnPremises => OnPrem,
        Layout.DiagramLayer.EastWest => EastWest,
        Layout.DiagramLayer.Inbound => Inbound,
        _ => Peering,
    };

    public static string LayerName(Layout.DiagramLayer l) => l switch
    {
        Layout.DiagramLayer.Internet => "Internet egress",
        Layout.DiagramLayer.OnPremises => "On-premises",
        Layout.DiagramLayer.EastWest => "East-west",
        Layout.DiagramLayer.Inbound => "Inbound (DNAT)",
        _ => "VNet peering",
    };
}
