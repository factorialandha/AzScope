using AzScope.Core.Analysis;
using AzScope.Core.Model;

namespace AzScope.Core.Layout;

public enum ShapeKind { Subscription, Vnet, Subnet, Internet, OnPremises, Firewall, Gateway, NatGateway, VirtualHub, External, ExternalColumn, ExposedNic, AppGateway, Workload, Tunnel, EdgeGroup, DnatSource }

/// <summary>Kinds of line. Inbound is traffic the internet starts, such as a firewall DNAT rule; new kinds go last so saved ordinals keep their meaning.</summary>
public enum DiagramLayer { Internet, OnPremises, EastWest, Peering, Inbound }

/// <summary>
/// Which lines the diagram shows. All: every connection. Ingress: traffic that starts outside (DNAT rules, App Gateway
/// frontends, resources with their own public IP). Egress: traffic out to the internet and on-premises. Security: the
/// exposure points (ingress, plus subnets whose egress bypasses the firewall), with everything else dimmed.
/// </summary>
public enum DiagramView { All, Ingress, Egress, Security }

public sealed class DiagramShape
{
    public string Id { get; set; } = "";
    public ShapeKind Kind { get; set; }
    public string Label { get; set; } = "";
    public List<string> Lines { get; set; } = [];
    public double X { get; set; }
    public double Y { get; set; }
    public double W { get; set; }
    public double H { get; set; }
    public string? Icon { get; set; }
    public string? ParentId { get; set; }
    public string? ResourceId { get; set; }
    public bool Warning { get; set; }
    public bool External { get; set; }
    /// <summary>Shape data written into Visio (R-VIS-3) and draw.io.</summary>
    public Dictionary<string, string> Data { get; set; } = [];
    public bool IsContainer => Kind is ShapeKind.Subscription or ShapeKind.Vnet or ShapeKind.Subnet or ShapeKind.ExternalColumn or ShapeKind.EdgeGroup;
    public double CenterX => X + W / 2;
    public double CenterY => Y + H / 2;
}

public sealed class DiagramConnector
{
    public string Id { get; set; } = "";
    public string FromId { get; set; } = "";
    public string ToId { get; set; } = "";
    public DiagramLayer Layer { get; set; }
    public bool Dashed { get; set; }
    public string Label { get; set; } = "";
    /// <summary>More about the line, one item per entry, shown on hover (such as each DNAT rule it stands for).</summary>
    public List<string> Details { get; set; } = [];
    /// <summary>Centre of the label box and its position along the curve (0..1), chosen to keep clear of shapes.</summary>
    public double LabelX { get; set; }
    public double LabelY { get; set; }
    public double LabelT { get; set; } = 0.5;
    /// <summary>Subnets whose paths use this connector, for highlighting the selected subnet.</summary>
    public HashSet<string> SubnetIds { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>
    /// For "one line per DNAT rule": the rule's source node, shared by both lines of that rule (source → firewall and
    /// firewall → target), so clicking either highlights the whole path. Null for every other line.
    /// </summary>
    public string? DnatRule { get; set; }
    /// <summary>
    /// The route every renderer draws: horizontal and vertical runs through the gaps between columns (and under
    /// them when a column is in the way), so lines don't cut through subscriptions, VNets or each other's lanes.
    /// It always ends with a horizontal run into the target's side.
    /// </summary>
    public List<DiagramPoint> Points { get; set; } = [];
}

public readonly record struct DiagramPoint(double X, double Y);

public sealed class Diagram
{
    public string Title { get; set; } = "";
    public string Subtitle { get; set; } = "";
    public double Width { get; set; }
    public double Height { get; set; }
    public List<DiagramShape> Shapes { get; set; } = [];
    public List<DiagramConnector> Connectors { get; set; } = [];
    /// <summary>The arrangement the layout chose (never Auto).</summary>
    public DiagramArrangement Arrangement { get; set; } = DiagramArrangement.Columns;
    /// <summary>Why the layout chose this arrangement, in a sentence for the toolbar (for example why Auto kept columns).</summary>
    public string ArrangementReason { get; set; } = "";
    /// <summary>Lines the router could not route round the boxes, drawn as a plain elbow instead. Ideally 0.</summary>
    public int RoutingFallbacks { get; set; }
    /// <summary>The view the diagram was drawn for (All, Ingress, Egress, Security).</summary>
    public DiagramView View { get; set; }
    /// <summary>
    /// Shapes to draw at full strength when nothing is clicked, with the rest dimmed: the exposure points in the
    /// Security view. Null draws everything the same.
    /// </summary>
    public HashSet<string>? Emphasized { get; set; }
    public DiagramShape? Find(string id) => Shapes.FirstOrDefault(s => s.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
}

public sealed class LayoutOptions
{
    /// <summary>Subscriptions to draw; null draws all. Anything referenced outside becomes an external placeholder.</summary>
    public HashSet<string>? Subscriptions { get; set; }
    public string? Title { get; set; }
    /// <summary>
    /// "N more resources" groups to draw open, by group shape id (see <see cref="DiagramLayout.IsGroupId"/>): every
    /// member is drawn, and the group shape becomes "Show fewer". Null or empty keeps the usual summary.
    /// </summary>
    public HashSet<string>? ExpandedGroups { get; set; }
    /// <summary>
    /// Draw each firewall DNAT rule as its own line, from a source node of its own (the rule, the sources it allows, the
    /// public address and port, the target) through the firewall to the VM or subnet it forwards to, instead of one
    /// grouped line per firewall from the internet.
    /// </summary>
    public bool SplitDnatRules { get; set; }
    /// <summary>
    /// In the hub and spoke layout, spokes start folded to a one-line card when there are more than this many.
    /// Null never folds by default (exports draw everything).
    /// </summary>
    public int? FoldSpokesAbove { get; set; }
    /// <summary>Folded (true) or open (false) per spoke, by subscription shape id; wins over <see cref="FoldSpokesAbove"/>.</summary>
    public Dictionary<string, bool>? FoldOverrides { get; set; }
    /// <summary>How subscriptions are arranged: hub and spoke when the estate looks like one (Auto), always, or one column each.</summary>
    public DiagramArrangement Arrangement { get; set; }
    /// <summary>Which lines to draw; see <see cref="DiagramView"/>. Lines outside the view are left out before routing, so the rest route cleanly.</summary>
    public DiagramView View { get; set; }
}

public enum DiagramArrangement { Auto, HubAndSpoke, Columns }

/// <summary>
/// Deterministic layout (R-VIS-6): the same snapshot always gives the same coordinates. Units are
/// 96-dpi pixels; exporters scale. Internet and on-premises sit in a left column, each subscription
/// is a column of VNets with their subnets in a two-column grid, and anything outside the drawn
/// scope goes in a dashed "Outside scope" column on the right.
/// </summary>
public static class DiagramLayout
{
    public const double Pad = 16, Gap = 28, SubnetW = 236, HeaderH = 40, EdgeNodeW = 168, EdgeNodeH = 92;

    public static Diagram Build(Snapshot snap, LayoutOptions? options = null)
    {
        options ??= new LayoutOptions();
        var index = new NetworkIndex(snap.Inventory);
        var inv = snap.Inventory;
        var paths = snap.Paths.ToDictionary(p => p.SubnetId, StringComparer.OrdinalIgnoreCase);
        var d = new Diagram();
        bool Included(string subId) => options.Subscriptions is null || options.Subscriptions.Contains(subId);

        var subs = inv.Subscriptions.Where(s => Included(s.Id) && inv.VirtualNetworks.Any(v => v.SubscriptionId.Equals(s.Id, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(s => IsHub(inv, s.Id)).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ThenBy(s => s.Id).ToList();

        // Left column: internet and on-premises.
        double top = 72;
        var internet = Add(d, new DiagramShape { Id = PathClassifier.InternetNode, Kind = ShapeKind.Internet, Label = "Internet", Lines = ["0.0.0.0/0"], X = Pad, Y = top, W = EdgeNodeW, H = EdgeNodeH, Icon = "internet" });
        var onpremLines = new List<string>();
        foreach (var lng in inv.LocalGateways.OrderBy(l => l.Name)) onpremLines.AddRange(lng.AddressPrefixes);
        foreach (var lr in inv.LearnedRoutes.Values.SelectMany(x => x).Where(x => !x.Origin.Equals("Network", StringComparison.OrdinalIgnoreCase)).Select(x => x.Network)) onpremLines.Add(lr);
        onpremLines = onpremLines.Distinct().Take(4).ToList();
        var asn = inv.LocalGateways.Select(l => l.BgpAsn).FirstOrDefault(a => a is not null);
        if (inv.LearnedRoutes.Count > 0) onpremLines.Add("learned over BGP");
        if (asn is not null) onpremLines.Add($"ASN {asn}");
        var onprem = Add(d, new DiagramShape
        {
            Id = PathClassifier.OnPremNode, Kind = ShapeKind.OnPremises, Label = "On-premises",
            Lines = onpremLines.Count > 0 ? onpremLines : ["via VPN or ExpressRoute"],
            X = Pad, Y = top + EdgeNodeH + 220, W = EdgeNodeW, H = EdgeNodeH + 16 * Math.Max(0, onpremLines.Count - 2), Icon = "on-premises",
        });

        // Hub subscriptions (gateways, firewalls) in the middle column, everything else stacked to their right,
        // so spoke paths run right-to-left into the hub and out to the internet or on-premises.
        // Leave room between the Internet/on-premises column and the hubs for the gateway link labels.
        var widestEdgeLabel = inv.Circuits.Select(c => LabelSize($"ExpressRoute · {c.Name}").W).Append(LabelSize("S2S VPN · standby").W).Max();
        double edgeX = Pad + EdgeNodeW + Math.Max(90, widestEdgeLabel + 30);
        double maxBottom = onprem.Y + onprem.H;
        bool Drawn(string subnetId) => subs.Any(x => x.Id.Equals(ResourceIds.SubscriptionOf(subnetId), StringComparison.OrdinalIgnoreCase));

        // Firewalls and gateways are the hops every flow passes through, so they stand on their own between the
        // internet/on-premises column and the subnets: firewalls level with the internet, gateways (with their tunnels)
        // in a group level with on-premises. Each keeps a note of the subnet that hosts it, and clicking either lights the other.
        double edgeW = 264, fy = top, edgeRight = edgeX;
        foreach (var fw in inv.Firewalls.Where(f => f.SubnetId is not null && Drawn(f.SubnetId)).OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase))
        {
            var shape = Add(d, new DiagramShape
            {
                Id = Key(fw.Id), Kind = ShapeKind.Firewall, Label = fw.Name, Icon = "firewall", ResourceId = fw.Id, X = edgeX, Y = fy, W = edgeW,
                Lines = [$"{fw.SkuTier} · {fw.PrivateIpAddress}", fw.FirewallPolicyId is null ? "classic rules" : $"policy {ResourceIds.NameOf(fw.FirewallPolicyId)}",
                         $"in {ResourceIds.NameOf(ResourceIds.Parent(fw.SubnetId!, 2))} / {ResourceIds.NameOf(fw.SubnetId!)}"],
                Data = { ["PrivateIp"] = fw.PrivateIpAddress ?? "", ["Sku"] = fw.SkuTier, ["Policy"] = fw.FirewallPolicyId ?? "", ["HostSubnet"] = Key(fw.SubnetId!) },
            });
            shape.H = ApplianceHeight(shape) - 6;
            fy += shape.H + Pad;
            edgeRight = edgeX + edgeW;
        }
        var gateways = inv.Gateways.Where(g => g.SubnetId is not null && Drawn(g.SubnetId))
            .OrderByDescending(g => g.IsExpressRoute).ThenBy(g => g.Name, StringComparer.OrdinalIgnoreCase).ToList();
        if (gateways.Count > 0)
        {
            var group = Add(d, new DiagramShape
            {
                Id = "column:gateways", Kind = ShapeKind.EdgeGroup, Label = "Gateways and tunnels", Icon = "connection",
                X = edgeX - Pad, Y = Math.Max(fy + 24, onprem.Y - HeaderH - 24), W = edgeW + 2 * Pad,
            });
            double gy = group.Y + HeaderH + 4;
            foreach (var gw in gateways)
            {
                var g = Add(d, new DiagramShape
                {
                    Id = Key(gw.Id), Kind = ShapeKind.Gateway, Label = gw.Name, Icon = gw.IsExpressRoute ? "expressroute" : "vnet-gateway", ResourceId = gw.Id,
                    X = edgeX, Y = gy, W = edgeW, ParentId = group.Id,
                    Lines = [$"{(gw.IsExpressRoute ? "ExpressRoute" : "VPN")} · {gw.Sku}{(gw.ActiveActive ? " · active-active" : "")}",
                             $"in {ResourceIds.NameOf(gw.VnetId)} / {ResourceIds.NameOf(gw.SubnetId!)}"],
                    Data = { ["GatewayType"] = gw.GatewayType, ["Sku"] = gw.Sku, ["HostSubnet"] = Key(gw.SubnetId!) },
                });
                g.H = ApplianceHeight(g) - 6;
                gy += g.H + 8;
                foreach (var cn in index.ConnectionsOf(gw).OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
                {
                    var far = cn.ExpressRouteCircuitId is { } er ? $"circuit {ResourceIds.NameOf(er)}"
                        : cn.LocalNetworkGatewayId is { } lng ? $"to {ResourceIds.NameOf(lng)}" : "";
                    var t = Add(d, new DiagramShape
                    {
                        Id = Key(cn.Id), Kind = ShapeKind.Tunnel, Label = cn.Name, Icon = "connection", ResourceId = cn.Id,
                        X = edgeX + 24, Y = gy, W = edgeW - 24, ParentId = group.Id,
                        Lines = [$"{(cn.ConnectionType.Length > 0 ? cn.ConnectionType : "connection")} · {(cn.ConnectionStatus.Length > 0 ? cn.ConnectionStatus : "status unknown")}{(cn.EnableBgp ? " · BGP" : "")}",
                                 .. far.Length > 0 ? new[] { far } : []],
                        Data = { ["Gateway"] = Key(gw.Id), ["Status"] = cn.ConnectionStatus, ["Bgp"] = cn.EnableBgp ? "yes" : "no" },
                    });
                    t.H = ApplianceHeight(t) - 6;
                    gy += t.H + 8;
                }
                gy += 8;
            }
            group.H = gy - group.Y;
            maxBottom = Math.Max(maxBottom, group.Y + group.H);
            edgeRight = group.X + group.W;
        }
        double colX = edgeRight > edgeX ? edgeRight + 90 : edgeX;
        var placedNat = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hubIds = HubSubscriptions(inv, subs, options.Arrangement == DiagramArrangement.HubAndSpoke);
        var hubSubs = subs.Where(s => hubIds.Contains(s.Id)).ToList();
        var spokeSubs = subs.Where(s => !hubIds.Contains(s.Id)).ToList();
        double x = colX;
        // Shapes in folded spokes are drawn as their card, so lines to them end there: by subscription, and by id for spoke VNets.
        var foldedSubs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var foldedIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        // Spokes in the hub's own subscription are VNets peered to a hub VNet (either side of the peering); they stand
        // beside the hub on their own. A VNet peered to no hub VNet stays in the hub's subscription block, so the
        // diagram never suggests a connection that doesn't exist.
        var hubVnets = hubSubs.ToDictionary(h => h.Id, h => HubVnets(inv, h.Id), StringComparer.OrdinalIgnoreCase);
        var spokeVnets = new List<(SubscriptionInfo Sub, VirtualNetwork Vnet)>();
        foreach (var h in hubSubs)
        {
            var hubs = hubVnets[h.Id];
            var hubVnetIds = hubs.Select(v => v.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var v in inv.VirtualNetworks.Where(v => v.SubscriptionId.Equals(h.Id, StringComparison.OrdinalIgnoreCase) && !hubs.Contains(v))
                         .OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase).ToList())
            {
                bool peered = v.Peerings.Any(p => hubVnetIds.Contains(p.RemoteVnetId))
                    || hubs.Any(hv => hv.Peerings.Any(p => p.RemoteVnetId.Equals(v.Id, StringComparison.OrdinalIgnoreCase)));
                if (peered) spokeVnets.Add((h, v));
                else hubs.Add(v);
            }
        }
        int spokeCount = spokeSubs.Count + spokeVnets.Count;
        // Chosen by hand, hub and spoke always applies (even with one spoke or none); only Auto has a threshold.
        bool hubAndSpoke = hubSubs.Count > 0 && options.Arrangement switch
        {
            DiagramArrangement.Columns => false,
            DiagramArrangement.HubAndSpoke => true,
            _ => spokeCount >= HubAndSpokeMinSpokes,
        };
        d.Arrangement = hubAndSpoke ? DiagramArrangement.HubAndSpoke : DiagramArrangement.Columns;
        d.ArrangementReason = ArrangementReason(inv, subs, hubSubs, spokeSubs, spokeVnets.Count, options.Arrangement, hubAndSpoke);
        if (hubAndSpoke)
            x = PlaceHubAndSpoke(d, inv, index, paths, hubSubs, hubVnets, spokeVnets, spokeSubs, top, placedNat, options, foldedSubs, foldedIds, ref maxBottom);
        else foreach (var column in new[] { hubSubs, spokeSubs }.Where(c => c.Count > 0))
        {
            double y0 = top - 40, colW = 0;
            foreach (var sub in column)
            {
                var (shape, bottom) = PlaceSubscription(d, inv, index, paths, sub, x, y0, placedNat, options.ExpandedGroups);
                colW = Math.Max(colW, shape.W);
                y0 = bottom + Gap;
                maxBottom = Math.Max(maxBottom, bottom);
            }
            x += colW + 110;
        }

        // Connectors from resolved paths
        var drawn = new HashSet<string>(d.Shapes.Select(s => s.Id), StringComparer.OrdinalIgnoreCase);
        var external = new List<DiagramShape>();
        string Alias(string k)
        {
            if ((foldedSubs.Count == 0 && foldedIds.Count == 0) || drawn.Contains(k)) return k;
            if (foldedIds.TryGetValue(k, out var vnetCard)) return vnetCard;
            if (!k.StartsWith("/subscriptions/", StringComparison.OrdinalIgnoreCase)) return k;
            return foldedSubs.TryGetValue(ResourceIds.SubscriptionOf(k), out var card) ? card : k;
        }
        string Resolve(string nodeId, string label, string detail)
        {
            var k = Alias(Key(nodeId));
            if (drawn.Contains(k)) return k;
            // Anything not drawn becomes an external placeholder.
            var ext = new DiagramShape
            {
                Id = k, Kind = ShapeKind.External, Label = label, External = true,
                Lines = [detail.Length > 0 ? detail : ExternalReason(snap, nodeId, options)], ResourceId = nodeId.StartsWith('/') ? nodeId : null,
                Icon = IconForId(nodeId), W = 220, H = 64,
            };
            drawn.Add(k); external.Add(ext);
            return k;
        }

        var conns = new Dictionary<string, DiagramConnector>(StringComparer.OrdinalIgnoreCase);
        DiagramConnector? Connect(string from, string to, DiagramLayer layer, bool dashed, string label, string? subnetId)
        {
            from = Alias(from); to = Alias(to);
            if (from.Equals(to, StringComparison.OrdinalIgnoreCase)) return null;
            var key = $"{layer}|{from}|{to}";
            if (!conns.TryGetValue(key, out var c))
                conns[key] = c = new DiagramConnector { Id = $"c{conns.Count + 1}", FromId = from, ToId = to, Layer = layer, Dashed = dashed, Label = label };
            if (subnetId is not null) c.SubnetIds.Add(subnetId);
            return c;
        }

        foreach (var sp in snap.Paths.Where(p => drawn.Contains(Alias(Key(p.SubnetId)))))
        {
            if (NetworkIndex.PlatformSubnets.Contains(sp.SubnetName) && sp.SubnetName != "AzureFirewallSubnet") continue;
            bool bypass = sp.PolicyCheck == "Bypass";
            Walk(sp.InternetPath, DiagramLayer.Internet, bypass, sp.SubnetId);
            if (sp.OnPremises is not (OnPremRoute.NoRoute or OnPremRoute.NoHybridConnectivity or OnPremRoute.Unknown))
                Walk(sp.OnPremisesPath, DiagramLayer.OnPremises, false, sp.SubnetId);
            foreach (var ew in sp.EastWest.Where(e => e.ViaNodeId is not null && e.Route is EastWestRoute.ViaAzureFirewall or EastWestRoute.ViaNva or EastWestRoute.ViaVirtualWanHub))
            {
                var via = Resolve(ew.ViaNodeId!, ResourceIds.NameOf(ew.ViaNodeId!), "");
                Connect(Key(sp.SubnetId), via, DiagramLayer.EastWest, false, "", sp.SubnetId);
                Connect(via, Resolve(ew.RemoteVnetId, ew.RemoteVnetName, ""), DiagramLayer.EastWest, false, "", sp.SubnetId);
            }
            // PaaS traffic that skips the firewall: service endpoints out to the internet edge, private endpoints in another VNet.
            var services = sp.PaasPaths.Where(x => x.Kind == PaasKind.ServiceEndpoint && x.BypassesInspection).Select(x => x.Name.Replace("Microsoft.", "")).ToList();
            if (services.Count > 0)
                Connect(Key(sp.SubnetId), PathClassifier.InternetNode, DiagramLayer.Internet, true, $"service endpoint · {string.Join(", ", services.Take(2))}{(services.Count > 2 ? " …" : "")}", sp.SubnetId);
            foreach (var pe in sp.PaasPaths.Where(x => x.Kind == PaasKind.PrivateEndpoint && x.BypassesInspection && x.EndpointVnetId is not null
                         && !x.EndpointVnetId.Equals(sp.VnetId, StringComparison.OrdinalIgnoreCase)).GroupBy(x => x.EndpointVnetId!, StringComparer.OrdinalIgnoreCase))
                Connect(Key(sp.SubnetId), Resolve(pe.Key, ResourceIds.NameOf(pe.Key), ""), DiagramLayer.EastWest, true, "private endpoint /32", sp.SubnetId);
        }

        // Application Gateways: inbound from the internet on a public frontend, then out to their backends.
        // An App Gateway in a folded spoke keeps its lines, ending on the spoke's card.
        foreach (var agw in inv.ApplicationGateways.Where(a => drawn.Contains(Alias(Key(a.Id)))))
        {
            var agwKey = Alias(Key(agw.Id));
            var backendSubnets = agw.BackendNicIds.Select(id => index.Nics.GetValueOrDefault(id)?.SubnetId)
                .Concat(agw.BackendAddresses.Select(index.SubnetContaining))
                .OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            var agwSubnet = agw.SubnetId ?? agw.Id;
            if (agw.PublicIpIds.Count > 0)
                Connect(PathClassifier.InternetNode, agwKey, DiagramLayer.Internet, false,
                    $"inbound · {agw.ListenerCount} listener{(agw.ListenerCount == 1 ? "" : "s")}", agwSubnet);
            foreach (var b in backendSubnets)
            {
                var to = Resolve(b, ResourceIds.NameOf(b), "");
                Connect(agwKey, to, DiagramLayer.EastWest, false, "backend", agwSubnet);
                if (conns.TryGetValue($"{DiagramLayer.EastWest}|{agwKey}|{to}", out var bc)) bc.SubnetIds.Add(b);
            }
        }

        // DNAT rules: the internet reaches a firewall's public IP, which forwards to a private target. Grouped, one line from
        // the internet per firewall and one on to each target subnet (or on-premises), whatever the number of rules; the
        // rules themselves are listed on hover. Split, every rule is its own line from its own source node. Targets in a
        // folded spoke end on its card.
        var dnatSources = new List<DiagramShape>();
        var dnat = new InboundFlowAnalyzer(index).Run().Where(f => f.RuleType == "DNAT" && f.FirewallId is not null).ToList();
        foreach (var fwRules in dnat.GroupBy(f => Key(f.FirewallId!), StringComparer.OrdinalIgnoreCase).Where(g => drawn.Contains(g.Key)).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var rules = fwRules.OrderBy(f => f.Order).ThenBy(f => f.Rule, StringComparer.OrdinalIgnoreCase).ToList();
            // Grouped (default): one line from the internet. Split: one line per rule from its origin, each its own connector.
            if (options.SplitDnatRules)
            {
                // Split: each rule starts at a node of its own that lists who may use it, and its line runs through the
                // firewall all the way to the device the rule translates to (or its subnet when the device isn't drawn).
                for (int i = 0; i < rules.Count; i++)
                {
                    var f = rules[i];
                    // Keyed by collection and rule, so a dragged node stays with its rule when rules are added or reordered.
                    var sourceId = $"dnat:{fwRules.Key}:{f.Collection}/{f.Rule}";
                    for (int n = 2; dnatSources.Any(x => x.Id == sourceId); n++) sourceId = $"dnat:{fwRules.Key}:{f.Collection}/{f.Rule}#{n}";
                    var source = DnatSourceShape(f, sourceId);
                    dnatSources.Add(source);
                    var sid = f.TargetSubnetId;
                    var risk = f.Risk == ExposureRisk.High ? " · high risk" : "";
                    var into = new DiagramConnector
                    {
                        Id = $"c{conns.Count + 1}", FromId = source.Id, ToId = fwRules.Key, Layer = DiagramLayer.Inbound,
                        Label = $"port {f.Ports}{risk}", Details = DnatDetails([f]).ToList(), DnatRule = source.Id,
                    };
                    conns[$"{DiagramLayer.Inbound}|{source.Id}|{fwRules.Key}"] = into;
                    var to = DnatDevice(f) ?? (sid is not null ? Resolve(sid, ResourceIds.NameOf(sid), "") : DnatTargetNode(f));
                    if (to.Length > 0)
                    {
                        var onward = new DiagramConnector
                        {
                            Id = $"c{conns.Count + 1}", FromId = fwRules.Key, ToId = to, Layer = DiagramLayer.Inbound,
                            Label = $"→ {f.Target}{risk}", Details = DnatDetails([f]).ToList(), DnatRule = source.Id,
                        };
                        conns[$"{DiagramLayer.Inbound}|{fwRules.Key}|{to}|{source.Id}"] = onward;
                        if (sid is not null) { into.SubnetIds.Add(sid); onward.SubnetIds.Add(sid); }
                    }
                }
                continue;
            }
            // Grouped (default): one line from the internet per firewall, and one on to each target.
            var grouped = Connect(PathClassifier.InternetNode, fwRules.Key, DiagramLayer.Inbound, false, DnatLabel(rules, toFirewall: true), null);
            if (grouped is null) continue;
            grouped.Details.AddRange(DnatDetails(rules));
            foreach (var t in rules.GroupBy(f => DnatTargetNode(f), StringComparer.OrdinalIgnoreCase).Where(t => t.Key.Length > 0))
            {
                var sid = t.First().TargetSubnetId;
                var to = sid is not null ? Resolve(sid, ResourceIds.NameOf(sid), "") : t.Key;
                // Selecting the target subnet highlights the lines that lead to it.
                if (sid is not null) grouped.SubnetIds.Add(sid);
                var onward = Connect(fwRules.Key, to, DiagramLayer.Inbound, false, DnatLabel(t.ToList(), toFirewall: false), sid);
                onward?.Details.AddRange(DnatDetails(t));
            }
        }
        // The drawn VM, private endpoint or NIC that holds a rule's translated address, if any.
        string? DnatDevice(InboundFlow f) =>
            f.TargetAddress.Length == 0 ? null
            : d.Shapes.FirstOrDefault(x => x.Kind is ShapeKind.Workload or ShapeKind.ExposedNic && !IsGroupId(x.Id)
                && x.Data.TryGetValue("PrivateIp", out var ips) && ips.Split(", ").Contains(f.TargetAddress))?.Id;
        string DnatTargetNode(InboundFlow f) =>
            f.TargetSubnetId is { } sid ? Key(sid)
            : IpPrefix.TryParse(f.TargetAddress, out var ip) && IsPrivate(ip) && drawn.Contains(PathClassifier.OnPremNode) ? PathClassifier.OnPremNode
            : "";

        // Exposed NICs: a public IP of their own means the internet can reach them directly, whatever the subnet's route says.
        foreach (var nicShape in d.Shapes.Where(s => s.Kind == ShapeKind.ExposedNic).ToList())
            if (nicShape.ParentId is { } parent)
                Connect(nicShape.Id, PathClassifier.InternetNode, DiagramLayer.Internet, true, "public IP",
                    d.Find(parent)?.ResourceId ?? parent);

        void Walk(ResolvedPath path, DiagramLayer layer, bool dashed, string subnetId)
        {
            if (path.Hops.Count < 2) return;
            string prev = Key(path.Hops[0].NodeId);
            for (int i = 1; i < path.Hops.Count; i++)
            {
                var h = path.Hops[i];
                // ExpressRoute circuits are drawn as the connector label, not a shape.
                if (h.NodeId.Contains("/expressRouteCircuits/", StringComparison.OrdinalIgnoreCase)) continue;
                var cur = Resolve(h.NodeId, h.Label, h.External ? h.Detail : "");
                string label = "";
                if (cur == PathClassifier.OnPremNode)
                {
                    var circuit = path.Hops.FirstOrDefault(x => x.NodeId.Contains("/expressRouteCircuits/", StringComparison.OrdinalIgnoreCase));
                    label = circuit is not null ? $"ExpressRoute · {circuit.Label}" : layer == DiagramLayer.Internet ? "forced tunnel" : "VPN";
                }
                else if (i == 1 && layer == DiagramLayer.Internet && path.DecidingRoute is { Source: "User" } r)
                    label = $"{Short(r.AddressPrefix)} UDR";
                Connect(prev, cur, layer, dashed, label, subnetId);
                prev = cur;
            }
        }

        // Standby VPN alongside ExpressRoute, and gateway uplinks with no subnet using them yet.
        foreach (var gw in inv.Gateways.Where(g => drawn.Contains(Key(g.Id))))
        {
            bool hasEr = inv.Gateways.Any(o => o.IsExpressRoute && o.VnetId.Equals(gw.VnetId, StringComparison.OrdinalIgnoreCase));
            var key = $"{DiagramLayer.OnPremises}|{Key(gw.Id)}|{PathClassifier.OnPremNode}";
            if (!conns.ContainsKey(key) && index.ConnectionsOf(gw).Any())
                conns[key] = new DiagramConnector
                {
                    Id = $"c{conns.Count + 1}", FromId = Key(gw.Id), ToId = PathClassifier.OnPremNode, Layer = DiagramLayer.OnPremises,
                    Dashed = !gw.IsExpressRoute && hasEr, Label = gw.IsExpressRoute ? "ExpressRoute" : hasEr ? "S2S VPN · standby" : "S2S VPN",
                };
        }

        // Peerings
        var peerPairs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var v in inv.VirtualNetworks.Where(v => drawn.Contains(Alias(Key(v.Id)))).OrderBy(v => v.Id, StringComparer.OrdinalIgnoreCase))
            foreach (var p in v.Peerings.OrderBy(p => p.RemoteVnetId, StringComparer.OrdinalIgnoreCase))
            {
                var a = Alias(Key(v.Id)); var b = Alias(Key(p.RemoteVnetId));
                if (a.Equals(b, StringComparison.OrdinalIgnoreCase)) continue;
                var pair = string.CompareOrdinal(a, b) < 0 ? $"{a}|{b}" : $"{b}|{a}";
                if (!peerPairs.Add(pair)) continue;
                var to = Resolve(p.RemoteVnetId, ResourceIds.NameOf(p.RemoteVnetId), "");
                conns[$"peer|{pair}"] = new DiagramConnector
                {
                    Id = $"c{conns.Count + 1}", FromId = a, ToId = to, Layer = DiagramLayer.Peering, Dashed = !NetworkIndex.IsConnected(p),
                    Label = NetworkIndex.IsConnected(p) ? "peered" : $"peering {p.PeeringState.ToLowerInvariant()}",
                };
            }

        // Outside-scope column
        if (external.Count > 0)
        {
            var col = Add(d, new DiagramShape { Id = "column:external", Kind = ShapeKind.ExternalColumn, Label = "Outside scope", X = x, Y = top - 40, W = 252, External = true });
            double ey = col.Y + HeaderH + 8;
            foreach (var e in external.OrderBy(e => e.Label, StringComparer.OrdinalIgnoreCase))
            {
                e.X = x + Pad; e.Y = ey; e.ParentId = col.Id;
                Add(d, e);
                ey += e.H + Pad;
            }
            col.H = ey - col.Y;
            maxBottom = Math.Max(maxBottom, col.Y + col.H);
            x += col.W + 40;
        }

        // Hybrid flows run gateway → tunnel → on-premises: split each gateway's on-premises line through its connections,
        // the ExpressRoute one through the circuit it names.
        var tunnels = d.Shapes.Where(x => x.Kind == ShapeKind.Tunnel).ToLookup(x => x.Data["Gateway"], StringComparer.OrdinalIgnoreCase);
        foreach (var c in conns.Values.Where(c => c.ToId == PathClassifier.OnPremNode && tunnels[c.FromId].Any()).ToList())
        {
            var list = tunnels[c.FromId].ToList();
            var circuit = c.Label.StartsWith("ExpressRoute · ") ? c.Label["ExpressRoute · ".Length..] : null;
            var pick = circuit is not null && list.Where(t => t.Lines.Any(l => l == $"circuit {circuit}")).ToList() is { Count: > 0 } m ? m : list;
            conns.Remove(conns.First(kv => ReferenceEquals(kv.Value, c)).Key);
            foreach (var t in pick)
            {
                foreach (var (from, to, label) in new[] { (c.FromId, t.Id, ""), (t.Id, c.ToId, c.Label) })
                {
                    var key = $"{c.Layer}|{from}|{to}";
                    if (!conns.TryGetValue(key, out var part))
                        conns[key] = part = new DiagramConnector { Id = $"c{conns.Count + 1}", FromId = from, ToId = to, Layer = c.Layer, Dashed = c.Dashed, Label = label };
                    else if (part.Label.Length == 0) part.Label = label;
                    part.Dashed &= c.Dashed;
                    part.SubnetIds.UnionWith(c.SubnetIds);
                }
            }
        }

        d.View = options.View;
        if (options.View != DiagramView.All)
        {
            var bypass = paths.Values.Where(p => p.PolicyCheck == "Bypass").Select(p => p.SubnetId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var kinds = d.Shapes.GroupBy(s => s.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First().Kind, StringComparer.OrdinalIgnoreCase);
            bool FromExposedNic(DiagramConnector c) => kinds.GetValueOrDefault(c.FromId) == ShapeKind.ExposedNic;
            bool Ingress(DiagramConnector c) => c.Layer == DiagramLayer.Inbound
                || c.Layer == DiagramLayer.Internet && (c.FromId == PathClassifier.InternetNode || FromExposedNic(c));
            bool Egress(DiagramConnector c) => c.Layer is DiagramLayer.Internet or DiagramLayer.OnPremises && c.FromId != PathClassifier.InternetNode;
            bool Keep(DiagramConnector c) => options.View switch
            {
                DiagramView.Ingress => Ingress(c),
                DiagramView.Egress => Egress(c),
                _ => Ingress(c) || c.Layer == DiagramLayer.Internet && c.SubnetIds.Overlaps(bypass),
            };
            foreach (var kv in conns.Where(kv => !Keep(kv.Value)).ToList()) conns.Remove(kv.Key);
            if (options.View == DiagramView.Security)
            {
                // Exposure points stand out: anything reachable from outside, flagged shapes (a subnet that bypasses
                // the firewall, an App Gateway without WAF) and where each exposed line starts and ends (DNAT source
                // nodes, placed later, come in as line starts).
                var e = d.Shapes.Where(s => s.Warning || s.Kind == ShapeKind.ExposedNic).Select(s => s.Id)
                    .Concat(conns.Values.SelectMany(c => new[] { c.FromId, c.ToId }));
                d.Emphasized = new HashSet<string>(e, StringComparer.OrdinalIgnoreCase);
            }
        }
        d.Connectors = conns.Values.OrderBy(c => c.Layer).ThenBy(c => c.FromId, StringComparer.Ordinal).ThenBy(c => c.ToId, StringComparer.Ordinal).ToList();
        for (int i = 0; i < d.Connectors.Count; i++) d.Connectors[i].Id = $"c{i + 1}";
        // Split DNAT rules: each rule's source node stands in rows above the rest of the diagram, starting over the
        // internet node, so its line drops down into the firewall and on to the target.
        if (dnatSources.Count > 0)
        {
            const double sw = 220, sg = 24;
            double startX = internet.X, width = Math.Max(Math.Max(x, 900) - startX, sw);
            int perRow = Math.Clamp((int)((width + sg) / (sw + sg)), 1, 6);
            var rows = dnatSources.Chunk(perRow).ToList();
            double band = rows.Sum(r => r.Max(n => n.H) + sg) + 40;
            foreach (var sh in d.Shapes) sh.Y += band;
            maxBottom += band;
            double ry = top - 40;
            foreach (var row in rows)
            {
                double rx = startX;
                foreach (var n in row) { n.X = rx; n.Y = ry; Add(d, n); rx += sw + sg; }
                ry += row.Max(n => n.H) + sg;
                x = Math.Max(x, rx + 40);
            }
        }
        d.Width = Math.Max(x, 900);
        d.Height = maxBottom + 40;
        if (snap.DiagramOffsets is { Count: > 0 } offsets) ApplyOffsets(d, offsets);
        Route(d);
        PlaceLabels(d);
        d.Title = (options.Title ?? "Network flow by subscription and VNet") + (snap.Meta.Redacted ? $" · {SnapshotMeta.RedactedLabel}" : "");
        d.Subtitle = $"{snap.Meta.Scope.Describe()} · snapshot {snap.Meta.TakenAt:dd MMM yyyy HH:mm} UTC" + (snap.Meta.ScannedBy.Length > 0 ? $" · scanned by {snap.Meta.ScannedBy}" : "");
        return d;
    }

    private static readonly IpPrefix[] Rfc1918 = [IpPrefix.Parse("10.0.0.0/8"), IpPrefix.Parse("172.16.0.0/12"), IpPrefix.Parse("192.168.0.0/16"), IpPrefix.Parse("100.64.0.0/10")];
    private static bool IsPrivate(IpPrefix p) => Rfc1918.Any(r => r.Contains(p));

    /// <summary>
    /// A DNAT line's label: the public port and where it goes for one rule, else how many rules (and how many are high
    /// risk, such as remote management open to any source).
    /// </summary>
    private static string DnatLabel(IReadOnlyList<InboundFlow> rules, bool toFirewall)
    {
        int high = rules.Count(f => f.Risk == ExposureRisk.High);
        var risk = high == 0 ? "" : high == rules.Count && rules.Count == 1 ? " · high risk" : $" · {high} high risk";
        if (rules.Count == 1)
            return toFirewall ? $"DNAT · port {rules[0].Ports}{risk}" : $"DNAT → {rules[0].Target}{risk}";
        return $"DNAT · {rules.Count} rules{risk}";
    }

    /// <summary>One line per rule for the hover text, at most 20.</summary>
    private static IEnumerable<string> DnatDetails(IEnumerable<InboundFlow> rules)
    {
        var list = rules.ToList();
        foreach (var f in list.Take(20))
            yield return $"{f.Rule} ({f.Collection}): from {f.Source} to {f.Destination} port {f.Ports} → {f.Target}" + (f.Risk == ExposureRisk.High ? " · high risk" : "");
        if (list.Count > 20) yield return $"… and {list.Count - 20} more on the Inbound flows tab";
    }

    /// <summary>The hub and spoke layout is used once a hub has at least this many spoke subscriptions.</summary>
    public const int HubAndSpokeMinSpokes = 4;

    private static string ArrangementReason(Inventory inv, List<SubscriptionInfo> subs, List<SubscriptionInfo> hubs, List<SubscriptionInfo> spokes,
        int spokeVnets, DiagramArrangement asked, bool hubAndSpoke)
    {
        string Names(IEnumerable<SubscriptionInfo> x) { var l = x.Select(s => s.Name).ToList(); return string.Join(", ", l.Take(2)) + (l.Count > 2 ? $" and {l.Count - 2} more" : ""); }
        string N(int n, string what) => $"{n} {what}{(n == 1 ? "" : "s")}";
        string Spokes() => string.Join(" and ", new[] { spokeVnets > 0 ? N(spokeVnets, "spoke VNet") + " in the hub's subscription" : "",
            spokes.Count > 0 ? N(spokes.Count, "spoke subscription") : "" }.Where(t => t.Length > 0));
        if (hubAndSpoke)
            return spokes.Count + spokeVnets == 0
                ? $"Hub and spoke: hub {Names(hubs)}. It has no other VNets and no other subscription is drawn, so there are no spokes beside it."
                : $"Hub and spoke: hub {Names(hubs)}, {Spokes()}.";
        if (asked == DiagramArrangement.Columns) return "Columns, as chosen.";
        const string prefix = "Auto chose columns";
        if (subs.Count < 2 && hubs.Count == 0)
            return $"{prefix}: the one subscription drawn holds no firewall, gateway or Route Server. Pick Hub and spoke to put its most peered VNet in the middle.";
        if (hubs.Count == 0)
            return inv.VirtualHubs.Any(h => !h.IsRouteServer)
                ? $"{prefix}: the hub is a Virtual WAN hub, which has no VNet to draw in the middle, and no subscription peers with two or more others."
                : $"{prefix}: no subscription holds a firewall or VPN/ExpressRoute gateway, and none peers with two or more other subscriptions.";
        if (spokes.Count + spokeVnets == 0)
            return $"{prefix}: every subscription drawn holds a firewall or gateway ({Names(hubs)}) and has no other VNets, so there is no spoke.";
        return $"{prefix}: hub {Names(hubs)} has {Spokes()}; Auto switches at {HubAndSpokeMinSpokes} spokes. Pick Hub and spoke to use it anyway.";
    }

    /// <summary>
    /// The hub subscriptions: those holding a firewall or gateway. When none does (the hub kit is elsewhere, or not
    /// scanned), the subscription whose VNets peer with the most VNets in other subscriptions is the hub, if it has
    /// at least two such peerings, or always when <paramref name="force"/> is set.
    /// </summary>
    private static HashSet<string> HubSubscriptions(Inventory inv, List<SubscriptionInfo> subs, bool force)
    {
        var ids = new HashSet<string>(subs.Where(s => IsHub(inv, s.Id)).Select(s => s.Id), StringComparer.OrdinalIgnoreCase);
        int CrossPeerings(SubscriptionInfo s) => inv.VirtualNetworks.Where(v => v.SubscriptionId.Equals(s.Id, StringComparison.OrdinalIgnoreCase))
            .SelectMany(v => v.Peerings).Select(p => ResourceIds.SubscriptionOf(p.RemoteVnetId))
            .Count(r => !r.Equals(s.Id, StringComparison.OrdinalIgnoreCase));
        // The best candidate: hub kit first, then the most peerings to other subscriptions, then the most VNets, then name.
        SubscriptionInfo? Best(IEnumerable<SubscriptionInfo> from) => from
            .OrderByDescending(s => IsHub(inv, s.Id)).ThenByDescending(CrossPeerings)
            .ThenByDescending(s => inv.VirtualNetworks.Count(v => v.SubscriptionId.Equals(s.Id, StringComparison.OrdinalIgnoreCase)))
            .ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
        if (force)
        {
            // Chosen by hand: always one hub at least, and never every subscription a hub.
            if (ids.Count == 0 || (ids.Count == subs.Count && subs.Count > 1)) { ids.Clear(); if (Best(subs) is { } b) ids.Add(b.Id); }
            return ids;
        }
        if (ids.Count > 0 || subs.Count < 2) return ids;
        var best = Best(subs)!;
        if (CrossPeerings(best) >= 2) ids.Add(best.Id);
        return ids;
    }

    /// <summary>True for a spoke subscription card or box, which the app folds and opens.</summary>
    public static bool IsSpoke(DiagramShape s) => s.Kind is ShapeKind.Subscription or ShapeKind.Vnet && s.Data.GetValueOrDefault("Role") == "spoke";

    /// <summary>True for a spoke drawn folded, as a one-line card.</summary>
    public static bool IsFolded(DiagramShape s) => s.Kind is ShapeKind.Subscription or ShapeKind.Vnet && s.Data.GetValueOrDefault("Folded") == "true";

    /// <summary>A VNet with hub kit: a firewall, a VPN or ExpressRoute gateway, or a Route Server.</summary>
    private static bool HasHubKit(Inventory inv, VirtualNetwork v) =>
        inv.Gateways.Any(g => g.VnetId.Equals(v.Id, StringComparison.OrdinalIgnoreCase))
        || inv.Firewalls.Any(f => f.SubnetId?.StartsWith(v.Id + "/", StringComparison.OrdinalIgnoreCase) == true)
        || v.Subnets.Any(sn => sn.Name.Equals("RouteServerSubnet", StringComparison.OrdinalIgnoreCase));

    /// <summary>The hub VNets of a hub subscription: those with hub kit, else the one with the most peerings.</summary>
    private static HashSet<VirtualNetwork> HubVnets(Inventory inv, string subId)
    {
        var vnets = inv.VirtualNetworks.Where(v => v.SubscriptionId.Equals(subId, StringComparison.OrdinalIgnoreCase)).ToList();
        var kit = vnets.Where(v => HasHubKit(inv, v)).ToHashSet();
        if (kit.Count == 0 && vnets.Count > 0)
            kit.Add(vnets.OrderByDescending(v => v.Peerings.Count).ThenBy(v => v.Name, StringComparer.OrdinalIgnoreCase).First());
        return kit;
    }

    /// <summary>
    /// Hub and spoke: the hub subscriptions in the middle with internet, on-premises, firewalls and gateways above them,
    /// and the spokes split into a column on each side, so a large estate is about a third as long as one column of
    /// spokes. A spoke is either a VNet in the hub's own subscription (drawn on its own, labelled with its subscription)
    /// or another subscription. Spokes can be folded to a card. Returns the x where the outside-scope column goes.
    /// </summary>
    private static double PlaceHubAndSpoke(Diagram d, Inventory inv, NetworkIndex index, Dictionary<string, SubnetPaths> paths,
        List<SubscriptionInfo> hubSubs, Dictionary<string, HashSet<VirtualNetwork>> hubVnets, List<(SubscriptionInfo Sub, VirtualNetwork Vnet)> spokeVnets,
        List<SubscriptionInfo> spokeSubs, double top, HashSet<string> placedNat, LayoutOptions options,
        Dictionary<string, string> foldedSubs, Dictionary<string, string> foldedIds, ref double maxBottom)
    {
        // Everything drawn so far (internet, on-premises, firewalls, gateways) moves as one block above the hubs.
        int edgeCount = d.Shapes.Count;
        double eMinX = d.Shapes.Min(s => s.X), eMaxX = d.Shapes.Max(s => s.X + s.W), eBottom = d.Shapes.Max(s => s.Y + s.H);
        bool foldByDefault = options.FoldSpokesAbove is int above && spokeVnets.Count + spokeSubs.Count > above;
        bool Folded(string id) => options.FoldOverrides is { } o && o.TryGetValue(id, out var f) ? f : foldByDefault;

        // Place each block at the origin first, then move it into its column.
        var blocks = new List<(int From, int To, DiagramShape Shape)>();
        foreach (var sub in hubSubs)
        {
            int from = d.Shapes.Count;
            var shape = PlaceSubscription(d, inv, index, paths, sub, 0, 0, placedNat, options.ExpandedGroups, hubVnets[sub.Id]).Shape;
            blocks.Add((from, d.Shapes.Count, shape));
        }
        foreach (var (sub, vnet) in spokeVnets)
        {
            int from = d.Shapes.Count;
            DiagramShape shape;
            if (Folded(Key(vnet.Id)))
            {
                shape = FoldedVnet(d, inv, paths, sub, vnet);
                foreach (var id in InsideVnet(inv, vnet)) foldedIds[id] = shape.Id;
            }
            else shape = PlaceVnet(d, inv, index, paths, vnet, 0, 0, VnetWidth(inv, vnet), null, placedNat, options.ExpandedGroups, sub);
            shape.Data["Role"] = "spoke";
            blocks.Add((from, d.Shapes.Count, shape));
        }
        foreach (var sub in spokeSubs)
        {
            int from = d.Shapes.Count;
            DiagramShape shape;
            if (Folded(sub.ResourceId.ToLowerInvariant()))
            {
                shape = FoldedSubscription(d, inv, paths, sub);
                foldedSubs[sub.Id] = shape.Id;
            }
            else shape = PlaceSubscription(d, inv, index, paths, sub, 0, 0, placedNat, options.ExpandedGroups).Shape;
            shape.Data["Role"] = "spoke";
            blocks.Add((from, d.Shapes.Count, shape));
        }
        void Move((int From, int To, DiagramShape Shape) b, double x, double y)
        {
            for (int i = b.From; i < b.To; i++) { d.Shapes[i].X += x; d.Shapes[i].Y += y; }
        }

        // Spokes in order (the hub's own VNets first, then other subscriptions by name), each to the shorter side.
        var left = new List<(int From, int To, DiagramShape Shape)>(); var right = new List<(int From, int To, DiagramShape Shape)>();
        double leftH = 0, rightH = 0;
        foreach (var b in blocks.Skip(hubSubs.Count))
        {
            if (leftH <= rightH) { left.Add(b); leftH += b.Shape.H + Gap; }
            else { right.Add(b); rightH += b.Shape.H + Gap; }
        }
        var hubs = blocks.Take(hubSubs.Count).ToList();
        double leftW = left.Count > 0 ? left.Max(b => b.Shape.W) : 0, rightW = right.Count > 0 ? right.Max(b => b.Shape.W) : 0;
        double hubW = hubs.Max(b => b.Shape.W), midW = Math.Max(hubW, eMaxX - eMinX);
        const double Lane = 130;
        double leftX = Pad, midX = leftX + leftW + Lane, rightX = midX + midW + Lane;

        double edgeDx = midX + (midW - (eMaxX - eMinX)) / 2 - eMinX;
        for (int i = 0; i < edgeCount; i++) d.Shapes[i].X += edgeDx;

        double y0 = top - 40;
        foreach (var b in left) { Move(b, leftX, y0); y0 += b.Shape.H + Gap; maxBottom = Math.Max(maxBottom, b.Shape.Y + b.Shape.H); }
        y0 = top - 40;
        foreach (var b in right) { Move(b, rightX, y0); y0 += b.Shape.H + Gap; maxBottom = Math.Max(maxBottom, b.Shape.Y + b.Shape.H); }
        // Hubs below the edge block, centred against the taller side when that is longer.
        double hubsH = hubs.Sum(b => b.Shape.H + Gap) - Gap, sideBottom = top - 40 + Math.Max(leftH, rightH) - Gap;
        double hy = Math.Max(eBottom + 110, (top - 40 + sideBottom) / 2 - hubsH / 2);
        foreach (var b in hubs) { Move(b, midX + (midW - b.Shape.W) / 2, hy); hy += b.Shape.H + Gap; maxBottom = Math.Max(maxBottom, b.Shape.Y + b.Shape.H); }
        return rightX + rightW + 110;
    }

    /// <summary>Ids of what a VNet draws inside it (subnets, NAT gateways, App Gateways, NICs), for lines to end on its folded card.</summary>
    private static IEnumerable<string> InsideVnet(Inventory inv, VirtualNetwork vnet)
    {
        yield return Key(vnet.Id);
        var subnets = new HashSet<string>(vnet.Subnets.Select(sn => sn.Id), StringComparer.OrdinalIgnoreCase);
        foreach (var sn in vnet.Subnets)
        {
            yield return Key(sn.Id);
            if (sn.NatGatewayId is { } nat) yield return Key(nat);
        }
        foreach (var a in inv.ApplicationGateways.Where(a => a.SubnetId is { } sid && subnets.Contains(sid))) yield return Key(a.Id);
        foreach (var n in inv.NetworkInterfaces.Where(n => n.SubnetId is { } sid && subnets.Contains(sid))) yield return Key(n.Id);
    }

    /// <summary>A spoke VNet drawn as a card: its subnets, address space, internet egress and subscription.</summary>
    private static DiagramShape FoldedVnet(Diagram d, Inventory inv, Dictionary<string, SubnetPaths> paths, SubscriptionInfo sub, VirtualNetwork vnet)
    {
        var subnets = vnet.Subnets.Where(s => !NetworkIndex.PlatformSubnets.Contains(s.Name)).ToList();
        var egress = subnets.Select(s => paths.GetValueOrDefault(s.Id)).OfType<SubnetPaths>()
            .GroupBy(p => p.Internet).OrderByDescending(g => g.Count()).ThenBy(g => g.Key).Select(g => EgressText(g.Key)).Where(t => t.Length > 0).ToList();
        int bypass = subnets.Count(s => paths.GetValueOrDefault(s.Id)?.PolicyCheck == "Bypass");
        var lines = new List<string>
        {
            $"{subnets.Count} subnet{(subnets.Count == 1 ? "" : "s")} · in {sub.Name}",
            string.Join(", ", vnet.AddressPrefixes.Take(2)) + (vnet.AddressPrefixes.Count > 2 ? " …" : ""),
        };
        if (egress.Count > 0) lines.Add(egress[0] + (egress.Count > 1 ? $" (+{egress.Count - 1} other)" : ""));
        if (bypass > 0) lines.Add($"{bypass} subnet{(bypass == 1 ? "" : "s")} bypass the firewall");
        return Add(d, new DiagramShape
        {
            Id = Key(vnet.Id), Kind = ShapeKind.Vnet, Icon = "vnet", ResourceId = vnet.Id, Label = vnet.Name,
            W = SubnetW + 4 * Pad, H = HeaderH + 16 * lines.Count + 10, Lines = lines, Warning = bypass > 0,
            Data = { ["AddressSpace"] = string.Join(", ", vnet.AddressPrefixes), ["Location"] = vnet.Location, ["Subscription"] = sub.Name,
                     ["SubscriptionId"] = sub.Id, ["Folded"] = "true", ["Subnets"] = subnets.Count.ToString() },
        });
    }

    /// <summary>A spoke drawn as a card: its VNets, subnets and how it reaches the internet. Lines to anything inside end on it.</summary>
    private static DiagramShape FoldedSubscription(Diagram d, Inventory inv, Dictionary<string, SubnetPaths> paths, SubscriptionInfo sub)
    {
        var vnets = inv.VirtualNetworks.Where(v => v.SubscriptionId.Equals(sub.Id, StringComparison.OrdinalIgnoreCase)).ToList();
        var subnets = vnets.SelectMany(v => v.Subnets).Where(s => !NetworkIndex.PlatformSubnets.Contains(s.Name)).ToList();
        var egress = subnets.Select(s => paths.GetValueOrDefault(s.Id)).OfType<SubnetPaths>()
            .GroupBy(p => p.Internet).OrderByDescending(g => g.Count()).ThenBy(g => g.Key).Select(g => EgressText(g.Key)).Where(t => t.Length > 0).ToList();
        int bypass = subnets.Count(s => paths.GetValueOrDefault(s.Id)?.PolicyCheck == "Bypass");
        var lines = new List<string>
        {
            $"{vnets.Count} VNet{(vnets.Count == 1 ? "" : "s")} · {subnets.Count} subnet{(subnets.Count == 1 ? "" : "s")}",
            string.Join(", ", vnets.SelectMany(v => v.AddressPrefixes).Take(2)) + (vnets.Sum(v => v.AddressPrefixes.Count) > 2 ? " …" : ""),
        };
        if (egress.Count > 0) lines.Add(egress[0] + (egress.Count > 1 ? $" (+{egress.Count - 1} other)" : ""));
        if (bypass > 0) lines.Add($"{bypass} subnet{(bypass == 1 ? "" : "s")} bypass the firewall");
        return Add(d, new DiagramShape
        {
            Id = sub.ResourceId.ToLowerInvariant(), Kind = ShapeKind.Subscription, Icon = "subscription", ResourceId = sub.ResourceId,
            Label = sub.Access switch { SubscriptionAccess.Lighthouse => $"{sub.Name} · via Lighthouse", SubscriptionAccess.Guest => $"{sub.Name} · guest tenant", _ => sub.Name },
            W = SubnetW + 4 * Pad, H = HeaderH + 16 * lines.Count + 10, Lines = lines, Warning = bypass > 0,
            Data = { ["SubscriptionId"] = sub.Id, ["TenantId"] = sub.TenantId, ["Coverage"] = sub.Coverage.ToString(), ["Access"] = sub.Access.ToString(),
                     ["ManagingTenantId"] = sub.AccessTenantId ?? "", ["Folded"] = "true", ["VNets"] = vnets.Count.ToString(), ["Subnets"] = subnets.Count.ToString() },
        });
    }

    private static bool HasPlatform(Inventory inv, VirtualNetwork v) => inv.Gateways.Any(g => g.VnetId.Equals(v.Id, StringComparison.OrdinalIgnoreCase))
        || inv.Firewalls.Any(f => f.SubnetId?.StartsWith(v.Id + "/", StringComparison.OrdinalIgnoreCase) == true);
    private static int Cols(Inventory inv, VirtualNetwork v) => HasPlatform(inv, v) || v.Subnets.Count < 2 ? 1 : 2;
    private static double VnetWidth(Inventory inv, VirtualNetwork v) => Cols(inv, v) * SubnetW + (Cols(inv, v) - 1) * Pad + 2 * Pad;

    /// <summary>Draws a subscription and its VNets (all of them, or only <paramref name="only"/>).</summary>
    private static (DiagramShape Shape, double Bottom) PlaceSubscription(Diagram d, Inventory inv, NetworkIndex index, Dictionary<string, SubnetPaths> paths,
        SubscriptionInfo sub, double x, double y0, HashSet<string> placedNat, HashSet<string>? expanded, HashSet<VirtualNetwork>? only = null)
    {
        var vnets = inv.VirtualNetworks.Where(v => v.SubscriptionId.Equals(sub.Id, StringComparison.OrdinalIgnoreCase) && (only is null || only.Contains(v)))
            .OrderByDescending(v => HasPlatform(inv, v)).ThenBy(v => v.Name, StringComparer.OrdinalIgnoreCase).ToList();
        double vnetW = vnets.Max(v => VnetWidth(inv, v));
        var subShape = Add(d, new DiagramShape
        {
            Id = sub.ResourceId.ToLowerInvariant(), Kind = ShapeKind.Subscription, X = x, Y = y0,
            Label = sub.Access switch { SubscriptionAccess.Lighthouse => $"{sub.Name} · via Lighthouse", SubscriptionAccess.Guest => $"{sub.Name} · guest tenant", _ => sub.Name },
            W = vnetW + 2 * Pad, Icon = "subscription", ResourceId = sub.ResourceId,
            Data = { ["SubscriptionId"] = sub.Id, ["TenantId"] = sub.TenantId, ["Coverage"] = sub.Coverage.ToString(), ["Access"] = sub.Access.ToString(),
                     ["ManagingTenantId"] = sub.AccessTenantId ?? "" },
        });
        double y = subShape.Y + HeaderH + 8;
        foreach (var vnet in vnets)
        {
            var vShape = PlaceVnet(d, inv, index, paths, vnet, x + Pad, y, vnetW, subShape.Id, placedNat, expanded, null);
            y += vShape.H + Pad;
        }
        subShape.H = y - subShape.Y + 4;
        return (subShape, subShape.Y + subShape.H);
    }

    /// <summary>
    /// Draws a VNet and its subnets. Inside a subscription box it has a parent; a spoke VNet drawn on its own beside the hub
    /// has none, and names its subscription (<paramref name="standalone"/>) so the subscription stays visible.
    /// </summary>
    private static DiagramShape PlaceVnet(Diagram d, Inventory inv, NetworkIndex index, Dictionary<string, SubnetPaths> paths, VirtualNetwork vnet,
        double x, double y, double w, string? parentId, HashSet<string> placedNat, HashSet<string>? expanded, SubscriptionInfo? standalone)
    {
        int cols = Cols(inv, vnet);
        var vShape = Add(d, new DiagramShape
        {
            Id = Key(vnet.Id), Kind = ShapeKind.Vnet,
            Label = $"{vnet.Name} · {string.Join(", ", vnet.AddressPrefixes)}" + (standalone is not null ? $" · in {standalone.Name}" : ""),
            X = x, Y = y, W = w, ParentId = parentId, Icon = "vnet", ResourceId = vnet.Id,
            Data = { ["AddressSpace"] = string.Join(", ", vnet.AddressPrefixes), ["Location"] = vnet.Location },
        });
        if (standalone is not null) { vShape.Data["Subscription"] = standalone.Name; vShape.Data["SubscriptionId"] = standalone.Id; }
        double sy = y + HeaderH;
        var subnets = vnet.Subnets.OrderBy(s => SubnetOrder(s.Name)).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
        for (int i = 0; i < subnets.Count; i += cols)
        {
            double rowH = 0;
            for (int c = 0; c < cols && i + c < subnets.Count; c++)
            {
                var sn = subnets[i + c];
                paths.TryGetValue(sn.Id, out var sp);
                var appliances = Appliances(inv, index, sn, placedNat, expanded).ToList();
                var lines = SubnetLines(sn, sp);
                // Firewalls and gateways are drawn on their own to the left; the subnet that hosts them says so.
                var hosted = inv.Firewalls.Where(f => string.Equals(f.SubnetId, sn.Id, StringComparison.OrdinalIgnoreCase)).Select(f => f.Name)
                    .Concat(inv.Gateways.Where(g => string.Equals(g.SubnetId, sn.Id, StringComparison.OrdinalIgnoreCase)).Select(g => g.Name)).ToList();
                if (hosted.Count > 0) lines.Add($"hosts {string.Join(", ", hosted.Take(2))}{(hosted.Count > 2 ? " …" : "")}");
                double textH = 36 + lines.Count * 15;
                double h = textH + appliances.Sum(a => ApplianceHeight(a)) + 6;
                double sx = vShape.X + Pad + c * (SubnetW + Pad);
                var snShape = Add(d, new DiagramShape
                {
                    Id = Key(sn.Id), Kind = ShapeKind.Subnet, Label = sn.Name, X = sx, Y = sy, W = SubnetW, H = h,
                    ParentId = vShape.Id, Icon = "subnet", ResourceId = sn.Id, Warning = sp?.PolicyCheck == "Bypass", Lines = lines,
                    Data = { ["Prefix"] = sn.Prefix, ["NSG"] = NameOrNone(sn.NetworkSecurityGroupId), ["RouteTable"] = NameOrNone(sn.RouteTableId),
                             ["InternetPath"] = sp?.Internet.ToString() ?? "", ["OnPremPath"] = sp?.OnPremises.ToString() ?? "" },
                });
                double ay = sy + textH;
                foreach (var a in appliances)
                {
                    a.X = sx + 8; a.Y = ay; a.W = SubnetW - 16; a.H = ApplianceHeight(a) - 6; a.ParentId = snShape.Id;
                    Add(d, a);
                    ay += ApplianceHeight(a);
                }
                rowH = Math.Max(rowH, h);
            }
            sy += rowH + Pad;
        }
        vShape.H = Math.Max(sy - y, HeaderH + 40);
        return vShape;
    }

    // Title row (about 17 px at 12.5 pt), 16 px per detail line at 11.5 pt, plus the content margins (7 + 6) and a 6 px gap.
    /// <summary>
    /// A split DNAT rule's own starting point: the rule, the sources it allows, the public address and port it listens
    /// on and the private target it forwards to. High-risk rules are flagged.
    /// </summary>
    private static DiagramShape DnatSourceShape(InboundFlow f, string id)
    {
        static string Cut(string t, int n = 30) => t.Length <= n ? t : t[..(n - 1)] + "…";
        var sources = f.Source.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        if (sources.Count == 0) sources = [f.SourceText];
        var lines = new List<string>();
        foreach (var src in sources.Take(3)) lines.Add(Cut($"from {(src == "*" ? "any source" : src)}"));
        if (sources.Count > 3) lines.Add($"and {sources.Count - 3} more sources");
        lines.Add(Cut($"to {f.Destination} port {f.Ports}"));
        lines.Add(Cut($"→ {f.Target}"));
        if (f.Risk == ExposureRisk.High) lines.Add("high risk");
        var shape = new DiagramShape
        {
            Id = id, Kind = ShapeKind.DnatSource, Label = Cut(f.Rule, 28), Lines = lines, W = 220, External = true, Warning = f.Risk == ExposureRisk.High,
            Icon = f.SourceKind == InboundSourceKind.OnPremisesOrOther ? "on-premises" : "internet",
            Data = { ["Rule"] = f.Rule, ["Collection"] = f.Collection, ["Firewall"] = f.Firewall, ["Sources"] = string.Join(", ", sources),
                     ["Destination"] = $"{f.Destination} port {f.Ports}", ["Target"] = f.Target, ["Risk"] = f.Risk.ToString() },
        };
        shape.H = ApplianceHeight(shape);
        return shape;
    }

    private static double ApplianceHeight(DiagramShape a) => 36 + 16 * Math.Max(1, a.Lines.Count);

    /// <summary>Estimated label box for an 10.5 to 11 pt label, shared by every renderer.</summary>
    public static (double W, double H) LabelSize(string label) => (label.Length * 6.3 + 10, 16);

    /// <summary>
    /// Puts each connector label at the point along its curve that overlaps the fewest shapes and earlier labels,
    /// trying the middle first. Deterministic, so exports stay comparable (R-VIS-6).
    /// </summary>
    private static void PlaceLabels(Diagram d)
    {
        // Obstacles in 200 px buckets, so a large estate only checks what is near each candidate.
        const double B = 200;
        var obstacles = new List<(double X, double Y, double W, double H)>();
        var buckets = new Dictionary<(int, int), List<int>>();
        void AddObstacle(double x, double y, double w, double h)
        {
            int k = obstacles.Count;
            obstacles.Add((x, y, w, h));
            for (int bx = (int)Math.Floor(x / B); bx <= (int)Math.Floor((x + w) / B); bx++)
                for (int by = (int)Math.Floor(y / B); by <= (int)Math.Floor((y + h) / B); by++)
                {
                    if (!buckets.TryGetValue((bx, by), out var list)) buckets[(bx, by)] = list = [];
                    list.Add(k);
                }
        }
        foreach (var s in d.Shapes)
        {
            if (IsFolded(s)) AddObstacle(s.X, s.Y, s.W, s.H);
            else if (s.Kind is ShapeKind.Subscription or ShapeKind.ExternalColumn or ShapeKind.EdgeGroup) AddObstacle(s.X, s.Y, s.W, 34); // header text
            else if (s.Kind == ShapeKind.Vnet) AddObstacle(s.X, s.Y, s.W, HeaderH);
            else AddObstacle(s.X, s.Y, s.W, s.H);
        }
        double[] ts = [0.5, 0.4, 0.6, 0.3, 0.7, 0.22, 0.78, 0.12, 0.88];
        var seen = new HashSet<int>();
        foreach (var c in d.Connectors.Where(c => c.Label.Length > 0 && c.Points.Count >= 2))
        {
            var (w, h) = LabelSize(c.Label);
            double best = double.MaxValue;
            // Candidates: the middle of each horizontal run (where a label reads best), then points along the route.
            var candidates = new List<(double T, double X, double Y, double Bias)>();
            for (int i = 0; i + 1 < c.Points.Count; i++)
                if (Math.Abs(c.Points[i].Y - c.Points[i + 1].Y) < 0.5 && Math.Abs(c.Points[i].X - c.Points[i + 1].X) >= w * 0.6)
                    candidates.Add((0.5, (c.Points[i].X + c.Points[i + 1].X) / 2, c.Points[i].Y, 0));
            foreach (var t in ts) { var (px0, py0) = Along(c.Points, t); candidates.Add((t, px0, py0, Math.Abs(t - 0.5) * 40 + 6)); }
            foreach (var (t, px, py, bias) in candidates)
            foreach (var below in new[] { false, true })
            {
                // Sit the label just above the line, or just below it when above is taken.
                double cx = px, cy = below ? py + h / 2 + 2 : py - h / 2 - 2;
                double cost = bias + (below ? 5 : 0); // prefer a horizontal run, above the line, when it is free
                seen.Clear();
                for (int bx = (int)Math.Floor((cx - w / 2) / B); bx <= (int)Math.Floor((cx + w / 2) / B); bx++)
                    for (int by = (int)Math.Floor((cy - h / 2) / B); by <= (int)Math.Floor((cy + h / 2) / B); by++)
                        if (buckets.TryGetValue((bx, by), out var list))
                            foreach (var k in list)
                            {
                                if (!seen.Add(k)) continue;
                                var o = obstacles[k];
                                double ox = Math.Max(0, Math.Min(cx + w / 2, o.X + o.W) - Math.Max(cx - w / 2, o.X));
                                double oy = Math.Max(0, Math.Min(cy + h / 2, o.Y + o.H) - Math.Max(cy - h / 2, o.Y));
                                cost += ox * oy;
                            }
                if (cost < best) { best = cost; c.LabelX = cx; c.LabelY = cy; c.LabelT = t; }
            }
            AddObstacle(c.LabelX - w / 2, c.LabelY - h / 2, w, h);
        }
    }

    /// <summary>The point a fraction <paramref name="t"/> of the way along a route.</summary>
    public static (double X, double Y) Along(IReadOnlyList<DiagramPoint> pts, double t)
    {
        double total = 0;
        for (int i = 0; i + 1 < pts.Count; i++) total += Dist(pts[i], pts[i + 1]);
        double want = total * t;
        for (int i = 0; i + 1 < pts.Count; i++)
        {
            double seg = Dist(pts[i], pts[i + 1]);
            if (want <= seg && seg > 0) { double f = want / seg; return (pts[i].X + (pts[i + 1].X - pts[i].X) * f, pts[i].Y + (pts[i + 1].Y - pts[i].Y) * f); }
            want -= seg;
        }
        return (pts[^1].X, pts[^1].Y);
        static double Dist(DiagramPoint a, DiagramPoint b) => Math.Abs(a.X - b.X) + Math.Abs(a.Y - b.Y);
    }

    /// <summary>SVG path data for a route, with rounded corners. WPF reads the same mini-language.</summary>
    public static string PathData(IReadOnlyList<DiagramPoint> pts, double radius = 8)
    {
        static string F(double v) => v.ToString("0.#", System.Globalization.CultureInfo.InvariantCulture);
        if (pts.Count < 2) return "";
        var sb = new System.Text.StringBuilder($"M{F(pts[0].X)},{F(pts[0].Y)}");
        for (int i = 1; i < pts.Count; i++)
        {
            var p = pts[i];
            if (i == pts.Count - 1) { sb.Append($" L{F(p.X)},{F(p.Y)}"); break; }
            var prev = pts[i - 1]; var next = pts[i + 1];
            double r1 = Math.Min(radius, Math.Max(Math.Abs(p.X - prev.X), Math.Abs(p.Y - prev.Y)) / 2);
            double r2 = Math.Min(radius, Math.Max(Math.Abs(next.X - p.X), Math.Abs(next.Y - p.Y)) / 2);
            double rr = Math.Min(r1, r2);
            var (ix, iy) = Step(p, prev, rr); var (ox, oy) = Step(p, next, rr);
            sb.Append($" L{F(ix)},{F(iy)} Q{F(p.X)},{F(p.Y)} {F(ox)},{F(oy)}");
        }
        return sb.ToString();
        static (double, double) Step(DiagramPoint from, DiagramPoint toward, double r)
        {
            double dx = Math.Sign(toward.X - from.X), dy = Math.Sign(toward.Y - from.Y);
            return (from.X + dx * r, from.Y + dy * r);
        }
    }

    /// <summary>
    /// Routes every connector on an 8 px grid with horizontal and vertical runs (A*), so lines go round boxes instead of
    /// through them. Subnets, appliances and the internet and on-premises nodes are solid; a route may cross into
    /// another subscription or VNet but pays for every step it spends there, so it prefers the gaps between columns
    /// and the space above or below them. Turns, and running along a cell another line already uses, cost extra,
    /// which spreads parallel lines into their own lanes. Deterministic: the same diagram always routes the same way.
    /// </summary>
    private static void Route(Diagram d)
    {
        const double Clear = 2;
        var byId = d.Shapes.ToDictionary(s => s.Id, StringComparer.OrdinalIgnoreCase);
        double minX = 0, minY = 56, maxX = d.Width + 80, maxY = d.Height + 80;
        // Large estates use a coarser grid so routing stays quick.
        double step = 8;
        while ((maxX - minX) / step * ((maxY - minY) / step) > 400_000) step += 4;
        int nx = (int)Math.Ceiling((maxX - minX) / step) + 1, ny = (int)Math.Ceiling((maxY - minY) / step) + 1;
        double Cx(int i) => minX + i * step;
        double Cy(int j) => minY + j * step;

        // For every cell: the smallest solid shape over it (-1 if none), and the innermost subscription or VNet it is in.
        var shapes = d.Shapes;
        var solid = new int[nx * ny]; Array.Fill(solid, -1);
        var room = new int[nx * ny]; Array.Fill(room, -1);
        var header = new bool[nx * ny];
        var near = new bool[nx * ny];
        // The gateways group is solid too: only lines to something inside it may cross it (see Free).
        static bool Solid(DiagramShape s) => s.Kind is not (ShapeKind.Subscription or ShapeKind.Vnet or ShapeKind.ExternalColumn) || IsFolded(s);
        void Paint(int idx, double x0, double y0, double x1, double y1, Action<int> f)
        {
            int i0 = Math.Max(0, (int)Math.Ceiling((x0 - minX) / step)), i1 = Math.Min(nx - 1, (int)Math.Floor((x1 - minX) / step));
            int j0 = Math.Max(0, (int)Math.Ceiling((y0 - minY) / step)), j1 = Math.Min(ny - 1, (int)Math.Floor((y1 - minY) / step));
            for (int j = j0; j <= j1; j++) for (int i = i0; i <= i1; i++) f(j * nx + i);
        }
        double Area(int k) => shapes[k].W * shapes[k].H;
        for (int k = 0; k < shapes.Count; k++)
        {
            var s = shapes[k];
            if (Solid(s))
            {
                Paint(k, s.X - Clear, s.Y - Clear, s.X + s.W + Clear, s.Y + s.H + Clear, c => { if (solid[c] < 0 || Area(solid[c]) > Area(k)) solid[c] = k; });
                Paint(k, s.X - 7, s.Y - 7, s.X + s.W + 7, s.Y + s.H + 7, c => near[c] = true);
            }
            else
            {
                Paint(k, s.X, s.Y, s.X + s.W, s.Y + s.H, c => { if (room[c] < 0 || Area(room[c]) > Area(k)) room[c] = k; });
                Paint(k, s.X, s.Y, s.X + s.W, s.Y + (s.Kind == ShapeKind.Vnet ? HeaderH : 34), c => header[c] = true);
            }
        }
        var index = new Dictionary<DiagramShape, int>();
        for (int k = 0; k < shapes.Count; k++) index[shapes[k]] = k;
        HashSet<int> Lineage(DiagramShape s)
        {
            var set = new HashSet<int>();
            for (DiagramShape? cur = s; cur is not null; cur = cur.ParentId is { } p && byId.TryGetValue(p, out var parent) ? parent : null) set.Add(index[cur]);
            return set;
        }

        var usedH = new byte[nx * ny]; var usedV = new byte[nx * ny];
        var haloH = new byte[nx * ny]; var haloV = new byte[nx * ny]; var portUse = new byte[nx * ny];
        const int Turn = 6, Foreign = 3, Header = 10, Near = 1, Parallel = 12, Cross = 2, Halo = 4, PortShare = 10;
        int[] dxs = [1, 0, -1, 0], dys = [0, 1, 0, -1];   // right, down, left, up
        int states = nx * ny * 4;
        var g = new int[states]; var from = new int[states]; var stamp = new int[states]; int gen = 0;
        int G(int st) => stamp[st] == gen ? g[st] : int.MaxValue;
        // A budget on search steps keeps huge estates quick; a connector over it gets a plain elbow. Counted, not timed, so deterministic.
        long budget = 4_000_000;
        // The obstacle-only retry has its own budget, so a very large estate still finishes in seconds.
        long fallbackBudget = 20_000_000;
        static List<DiagramPoint> Elbow(DiagramShape a, DiagramShape b)
        {
            bool right = b.CenterX >= a.CenterX;
            double x1 = right ? a.X + a.W : a.X, x2 = right ? b.X : b.X + b.W, mx = (x1 + x2) / 2;
            return [new(x1, a.CenterY), new(mx, a.CenterY), new(mx, b.CenterY), new(x2, b.CenterY)];
        }

        // Short connectors first, so they get the direct lanes and long ones go round them.
        foreach (var c in d.Connectors.OrderBy(c => byId.TryGetValue(c.FromId, out var a) && byId.TryGetValue(c.ToId, out var b)
                     ? Math.Abs(a.CenterX - b.CenterX) + Math.Abs(a.CenterY - b.CenterY) : 0).ThenBy(c => c.Id, StringComparer.Ordinal))
        {
            c.Points = [];
            if (!byId.TryGetValue(c.FromId, out var a) || !byId.TryGetValue(c.ToId, out var b)) continue;
            var la = Lineage(a); var lb = Lineage(b);
            var mine = new HashSet<int>(la); mine.UnionWith(lb);
            bool Free(int cell) { int o = solid[cell]; return o < 0 || (mine.Contains(o) && o != index[a] && o != index[b]); }

            // A connector between a subnet and an appliance drawn inside it needs no line: the nesting shows it.
            if (la.Contains(index[b]) || lb.Contains(index[a])) continue;

            // Ports: any grid row along the left and right sides, the middle preferred. The internet and
            // on-premises nodes sit at the left edge, so they are only joined on their right.
            List<(int Cell, int Dir, int Cost, DiagramPoint Port)> Ports(DiagramShape s, bool outward)
            {
                var list = new List<(int, int, int, DiagramPoint)>();
                int jc = (int)Math.Round((s.CenterY - minY) / step);
                int j0 = (int)Math.Ceiling((s.Y + 6 - minY) / step), j1 = (int)Math.Floor((s.Y + s.H - 6 - minY) / step);
                bool leftOk = s.Kind is not (ShapeKind.Internet or ShapeKind.OnPremises);
                int il = (int)Math.Floor((s.X - Clear - 0.01 - minX) / step), ir = (int)Math.Ceiling((s.X + s.W + Clear + 0.01 - minX) / step);
                for (int j = Math.Max(0, j0); j <= Math.Min(ny - 1, j1); j++)
                {
                    int cost = 2 * Math.Abs(j - jc);
                    if (leftOk && il >= 0 && Free(j * nx + il)) list.Add((j * nx + il, outward ? 2 : 0, cost, new DiagramPoint(s.X, Cy(j))));
                    if (ir < nx && Free(j * nx + ir)) list.Add((j * nx + ir, outward ? 0 : 2, cost, new DiagramPoint(s.X + s.W, Cy(j))));
                }
                return list;
            }
            var starts = Ports(a, true); var goals = Ports(b, false);
            if (starts.Count == 0 || goals.Count == 0)
            {
                c.Points = Elbow(a, b);
                d.RoutingFallbacks++;
                continue;
            }

            int H(int cell)
            {
                int ci = cell % nx, cj = cell / nx, best = int.MaxValue;
                foreach (var (gc, _, _, _) in goals) best = Math.Min(best, Math.Abs(gc % nx - ci) + Math.Abs(gc / nx - cj));
                return best;
            }
            // Weighted A* (weight 2) with lane costs while the budget lasts; then, or when that gives up, the same search
            // with obstacles only (no lane costs), which is far quicker and still never crosses a box. Only if both fail
            // does a line fall back to a plain elbow.
            int Search(int weight, int cap, bool lanes)
            {
                gen++;
                int expanded = 0, seq = 0;
                var open = new PriorityQueue<int, (int F, int Seq)>();
                foreach (var (cell, dir, pc, _) in starts)
                {
                    int st = cell * 4 + dir;
                    int cost0 = pc + portUse[cell] * PortShare;
                    if (cost0 >= G(st)) continue;
                    g[st] = cost0; stamp[st] = gen; from[st] = -1;
                    open.Enqueue(st, (cost0 + weight * H(cell), seq++));
                }
                int bestEnd = -1, bestCost = int.MaxValue;
                while (open.TryDequeue(out int st, out var pri))
                {
                    if (pri.F >= bestCost) break;
                    int cell = st >> 2, dir = st & 3, cost = g[st];
                    if (++expanded > cap) break;   // keep the best route found so far, if any
                    if (pri.F > cost + weight * H(cell)) continue; // stale
                    foreach (var (gc, gd, gcost, _) in goals)
                        if (gc == cell)
                        {
                            int total = cost + gcost + portUse[gc] * PortShare + (dir == gd ? 0 : Turn * 2);
                            if (total < bestCost) { bestCost = total; bestEnd = st; }
                        }
                    int ci = cell % nx, cj = cell / nx;
                    for (int nd = 0; nd < 4; nd++)
                    {
                        if (nd == ((dir + 2) & 3)) continue;
                        int ni = ci + dxs[nd], nj = cj + dys[nd];
                        if (ni < 0 || nj < 0 || ni >= nx || nj >= ny) continue;
                        int ncell = nj * nx + ni;
                        if (!Free(ncell)) continue;
                        int step1 = 1 + (nd == dir ? 0 : Turn);
                        if (room[ncell] >= 0 && !mine.Contains(room[ncell])) step1 += Foreign;
                        if (header[ncell]) step1 += Header;
                        if (near[ncell]) step1 += Near;
                        bool horiz = nd % 2 == 0;
                        // Sharing a lane costs more the more lines use it, up to a point, so a busy hub still routes.
                        if (lanes)
                            step1 += Math.Min(horiz ? usedH[ncell] : usedV[ncell], (byte)4) * Parallel + Math.Min(horiz ? usedV[ncell] : usedH[ncell], (byte)4) * Cross
                                   + Math.Min(horiz ? haloH[ncell] : haloV[ncell], (byte)3) * Halo;
                        int ns = ncell * 4 + nd, ng = cost + step1;
                        if (ng < G(ns)) { g[ns] = ng; stamp[ns] = gen; from[ns] = st; open.Enqueue(ns, (ng + weight * H(ncell), seq++)); }
                    }
                }
                budget -= expanded;
                return bestEnd;
            }
            int bestEnd = budget > 0 ? Search(2, 150_000, true) : -1;
            if (bestEnd < 0 && fallbackBudget > 0)
            {
                long before = budget;
                bestEnd = Search(2, 600_000, false);
                fallbackBudget -= before - budget;
            }
            if (bestEnd < 0)
            {
                c.Points = Elbow(a, b);
                d.RoutingFallbacks++;
                continue;
            }
            var cells = new List<int>();
            for (int st = bestEnd; st >= 0; st = from[st]) cells.Add(st >> 2);
            cells.Reverse();
            for (int i = 0; i < cells.Count; i++)
            {
                bool horiz = i + 1 < cells.Count ? cells[i + 1] / nx == cells[i] / nx : i > 0 && cells[i - 1] / nx == cells[i] / nx;
                int ci = cells[i] % nx, cj = cells[i] / nx;
                if (horiz)
                {
                    usedH[cells[i]] = (byte)Math.Min(usedH[cells[i]] + 1, 20);
                    // Keep the next parallel line a lane away: the rows either side cost a little more to run along.
                    if (cj > 0) haloH[cells[i] - nx] = (byte)Math.Min(haloH[cells[i] - nx] + 1, 20);
                    if (cj + 1 < ny) haloH[cells[i] + nx] = (byte)Math.Min(haloH[cells[i] + nx] + 1, 20);
                }
                else
                {
                    usedV[cells[i]] = (byte)Math.Min(usedV[cells[i]] + 1, 20);
                    if (ci > 0) haloV[cells[i] - 1] = (byte)Math.Min(haloV[cells[i] - 1] + 1, 20);
                    if (ci + 1 < nx) haloV[cells[i] + 1] = (byte)Math.Min(haloV[cells[i] + 1] + 1, 20);
                }
            }
            // Each port row on a side is used by one line where it can be, so lines meet a box at separate points.
            portUse[cells[0]] = (byte)Math.Min(portUse[cells[0]] + 1, 20);
            portUse[cells[^1]] = (byte)Math.Min(portUse[cells[^1]] + 1, 20);
            var startPort = starts.First(s => s.Cell == cells[0]).Port;
            var endPort = goals.Where(s => s.Cell == cells[^1]).OrderBy(s => s.Cost).First().Port;
            var pts = new List<DiagramPoint> { startPort };
            pts.AddRange(cells.Select(x => new DiagramPoint(Cx(x % nx), Cy(x / nx))));
            pts.Add(endPort);
            // Keep only the corners.
            var clean = new List<DiagramPoint>();
            foreach (var p in pts)
                if (clean.Count == 0 || Math.Abs(clean[^1].X - p.X) > 0.5 || Math.Abs(clean[^1].Y - p.Y) > 0.5) clean.Add(p);
            for (int i = clean.Count - 2; i >= 1; i--)
                if ((Math.Abs(clean[i - 1].X - clean[i].X) < 0.5 && Math.Abs(clean[i].X - clean[i + 1].X) < 0.5)
                    || (Math.Abs(clean[i - 1].Y - clean[i].Y) < 0.5 && Math.Abs(clean[i].Y - clean[i + 1].Y) < 0.5)) clean.RemoveAt(i);
            c.Points = clean;
        }
        var all = d.Connectors.SelectMany(c => c.Points).ToList();
        if (all.Count > 0)
        {
            d.Width = Math.Max(d.Width, all.Max(p => p.X) + 20);
            d.Height = Math.Max(d.Height, all.Max(p => p.Y) + 24);
        }
    }

    /// <summary>
    /// Moves shapes the user dragged (and everything inside them), then grows any box a moved shape now sticks out of,
    /// so the nesting still reads. Lines are routed afterwards, so they stay attached.
    /// </summary>
    private static void ApplyOffsets(Diagram d, Dictionary<string, ShapeOffset> offsets)
    {
        var byId = d.Shapes.ToDictionary(s => s.Id, StringComparer.OrdinalIgnoreCase);
        var children = d.Shapes.Where(s => s.ParentId is not null).ToLookup(s => s.ParentId!, StringComparer.OrdinalIgnoreCase);
        foreach (var (key, o) in offsets.OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            if (!byId.TryGetValue(key, out var s) || (o.Dx == 0 && o.Dy == 0)) continue;
            var group = new List<DiagramShape>();
            var stack = new Stack<DiagramShape>([s]);
            while (stack.Count > 0) { var x = stack.Pop(); group.Add(x); foreach (var c in children[x.Id]) stack.Push(c); }
            // Keep it on the page: not off the left edge or into the title.
            double dx = Math.Max(o.Dx, 8 - s.X), dy = Math.Max(o.Dy, 64 - s.Y);
            foreach (var x in group) { x.X += dx; x.Y += dy; }
        }
        int Depth(DiagramShape s) { int n = 0; for (var c = s; c.ParentId is { } p && byId.TryGetValue(p, out var parent); c = parent) n++; return n; }
        foreach (var box in d.Shapes.Where(s => s.IsContainer).OrderByDescending(Depth).ToList())
        {
            var inside = children[box.Id].ToList();
            if (inside.Count == 0) continue;
            double pad = 8, top = box.Kind == ShapeKind.Subnet ? 30 : HeaderH;
            double x0 = Math.Min(box.X, inside.Min(c => c.X) - pad), y0 = Math.Min(box.Y, inside.Min(c => c.Y) - top);
            double x1 = Math.Max(box.X + box.W, inside.Max(c => c.X + c.W) + pad), y1 = Math.Max(box.Y + box.H, inside.Max(c => c.Y + c.H) + pad);
            box.X = x0; box.Y = y0; box.W = x1 - x0; box.H = y1 - y0;
        }
        d.Width = Math.Max(d.Width, d.Shapes.Max(s => s.X + s.W) + 40);
        d.Height = Math.Max(d.Height, d.Shapes.Max(s => s.Y + s.H) + 40);
    }

    private static DiagramShape Add(Diagram d, DiagramShape s) { d.Shapes.Add(s); return s; }

    public static string Key(string id) => id.StartsWith("node:") || id.StartsWith("external:") || id.StartsWith("missing:") || id.StartsWith("column:") ? id : ResourceIds.Normalize(id);

    /// <summary>A short name for the estate's shape, for overview titles: never assume hub and spoke.</summary>
    public static string Topology(Inventory inv)
    {
        int vnets = inv.VirtualNetworks.Count;
        string count = vnets == 1 ? "1 VNet" : $"{vnets} VNets";
        if (inv.VirtualHubs.Any(h => !h.IsRouteServer)) return inv.VirtualNetworks.Count > 0 ? $"Virtual WAN, {count}" : "Virtual WAN";
        bool HasHubKit(VirtualNetwork v) =>
            inv.Gateways.Any(g => g.VnetId.Equals(v.Id, StringComparison.OrdinalIgnoreCase))
            || inv.Firewalls.Any(f => f.SubnetId?.StartsWith(v.Id + "/", StringComparison.OrdinalIgnoreCase) == true);
        var hubs = inv.VirtualNetworks.Where(v => HasHubKit(v) && v.Peerings.Count > 0).ToList();
        if (hubs.Count > 0) return hubs.Count == 1 ? $"hub and spoke, {count}" : $"{hubs.Count} hubs, {count}";
        if (inv.VirtualNetworks.Any(v => v.Peerings.Count > 0)) return $"peered VNets, {count}";
        return vnets == 0 ? "no VNets" : count;
    }

    private static bool IsHub(Inventory inv, string subId) =>
        inv.Gateways.Any(g => g.SubscriptionId.Equals(subId, StringComparison.OrdinalIgnoreCase))
        || inv.Firewalls.Any(f => f.SubscriptionId.Equals(subId, StringComparison.OrdinalIgnoreCase))
        || inv.VirtualNetworks.Any(v => v.SubscriptionId.Equals(subId, StringComparison.OrdinalIgnoreCase)
                                     && v.Subnets.Any(sn => sn.Name.Equals("RouteServerSubnet", StringComparison.OrdinalIgnoreCase)));

    private static int SubnetOrder(string name) => name switch
    {
        "AzureFirewallSubnet" => 0, "GatewaySubnet" => 1, "AzureFirewallManagementSubnet" => 2, "RouteServerSubnet" => 3, "AzureBastionSubnet" => 4, _ => 10,
    };

    private static IEnumerable<DiagramShape> Appliances(Inventory inv, NetworkIndex index, Subnet sn, HashSet<string> placedNat, HashSet<string>? expanded)
    {
        if (sn.NatGatewayId is not null && placedNat.Add(sn.NatGatewayId))
        {
            var nat = index.NatGateways.GetValueOrDefault(sn.NatGatewayId);
            yield return new DiagramShape
            {
                Id = Key(sn.NatGatewayId), Kind = ShapeKind.NatGateway, Label = $"NAT gateway {ResourceIds.NameOf(sn.NatGatewayId)}", Icon = "nat", ResourceId = sn.NatGatewayId,
                Lines = nat is null ? ["external"] : nat.PublicIpIds.Select(id => index.PublicIps.TryGetValue(id, out var p) ? $"{p.Name} {p.IpAddress}" : ResourceIds.NameOf(id)).ToList(),
            };
        }
        foreach (var agw in inv.ApplicationGateways.Where(a => string.Equals(a.SubnetId, sn.Id, StringComparison.OrdinalIgnoreCase)).OrderBy(a => a.Name))
        {
            var front = agw.PublicIpIds.Select(id => index.PublicIps.TryGetValue(id, out var p) && p.IpAddress is { Length: > 0 } ip0 ? $"public {ip0}" : "public IP")
                .Concat(agw.PrivateIpAddresses.Select(ip => $"private {ip}")).ToList();
            yield return new DiagramShape
            {
                Id = Key(agw.Id), Kind = ShapeKind.AppGateway, Label = agw.Name, Icon = "app-gateway", ResourceId = agw.Id, Warning = agw.PublicIpIds.Count > 0 && !AppGatewayWaf.Of(agw, inv).Inspects,
                Lines = [$"{agw.Sku} · {WafText(agw, inv)}", front.Count > 0 ? string.Join(", ", front) : "no frontend"],
                Data = { ["Sku"] = agw.Sku, ["WAF"] = WafText(agw, inv), ["Frontends"] = string.Join(", ", front), ["Listeners"] = agw.ListenerCount.ToString() },
            };
        }
        // What runs in the subnet: VMs, private endpoints and any other NIC, each drawn as the resource that owns the NIC
        // (VM → subnet, not VM → network interface → subnet). Ones with a public IP of their own come first (P1-20),
        // since the internet can reach them whatever the subnet's route says. A few are drawn; the rest are summed up.
        var owners = index.NicsIn(sn.Id)
            .GroupBy(n => n.VirtualMachineId ?? n.PrivateEndpointId ?? n.Id, StringComparer.OrdinalIgnoreCase)
            .Select(g => new Workload(g.Key, g.OrderBy(n => n.Id, StringComparer.OrdinalIgnoreCase).ToList()))
            .OrderBy(w => w.Rank).ThenBy(w => w.Name, StringComparer.OrdinalIgnoreCase).ThenBy(w => w.Id, StringComparer.OrdinalIgnoreCase).ToList();
        // VMs with a public IP and no NSG on the NIC or subnet come first, so they are drawn rather than summed up.
        bool Unprotected(Workload w) => w.Nics.Any(n => UnprotectedNics.PublicWithoutNsg(index, n));
        var exposed = owners.Where(w => w.Exposed).OrderByDescending(Unprotected).ToList();
        var inside = owners.Where(w => !w.Exposed).ToList();
        var ids = GroupIds(sn.Id);
        string exposedGroup = ids[0], insideGroup = ids[1];
        bool exposedOpen = expanded?.Contains(exposedGroup) == true, insideOpen = expanded?.Contains(insideGroup) == true;
        foreach (var w in exposed.Take(exposedOpen ? exposed.Count : MaxExposedNics).Concat(inside.Take(insideOpen ? inside.Count : MaxWorkloads)))
        {
            var pips = w.Nics.SelectMany(n => n.PublicIpIds).Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(id => index.PublicIps.TryGetValue(id, out var p) ? $"{p.Name} {p.IpAddress}".TrimEnd() : ResourceIds.NameOf(id)).ToList();
            var ips = w.Nics.SelectMany(n => n.PrivateIpAddresses.Count > 0 ? n.PrivateIpAddresses : n.PrivateIpAddress is { } ip ? [ip] : [])
                .Distinct().ToList();
            var what = w.Kind switch { "vm" => "", "private-endpoint" => "private endpoint · ", _ => "network interface · " };
            bool unprotected = Unprotected(w);
            yield return new DiagramShape
            {
                Id = Key(w.Nics[0].Id), Kind = w.Exposed ? ShapeKind.ExposedNic : ShapeKind.Workload, Icon = w.Kind, ResourceId = w.Id,
                Label = w.Name, Warning = unprotected,
                Lines = [.. pips, what + (ips.Count == 0 ? "no private IP" : string.Join(", ", ips.Take(2)) + (ips.Count > 2 ? " …" : "")),
                         .. unprotected ? new[] { NoNsgLine } : []],
                Data = { ["PublicIp"] = string.Join(", ", pips), ["PrivateIp"] = string.Join(", ", ips),
                         ["NetworkInterfaces"] = string.Join(", ", w.Nics.Select(n => n.Name)),
                         ["NSG"] = string.Join(", ", w.Nics.Select(n => NameOrNone(n.NetworkSecurityGroupId)).Where(x => x.Length > 0).Distinct()) },
            };
        }
        if (exposed.Count > MaxExposedNics)
        {
            var group = Group(exposedGroup, ShapeKind.ExposedNic, "public-ip", exposed, MaxExposedNics, exposedOpen, "with public IPs");
            int hiddenUnprotected = exposedOpen ? 0 : exposed.Skip(MaxExposedNics).Count(Unprotected);
            if (hiddenUnprotected > 0) { group.Warning = true; group.Lines.Add($"{hiddenUnprotected} with no NSG"); }
            yield return group;
        }
        if (inside.Count > MaxWorkloads)
            yield return Group(insideGroup, ShapeKind.Workload, "vm", inside, MaxWorkloads, insideOpen, "resources");
    }

    // The shape that sums up a subnet's extra resources, or, when it is open, offers to fold them away again.
    private static DiagramShape Group(string id, ShapeKind kind, string icon, List<Workload> all, int max, bool open, string what)
    {
        var hidden = all.Skip(max).ToList();
        return new DiagramShape
        {
            Id = id, Kind = kind, Icon = icon,
            Label = open ? "Show fewer" : $"{hidden.Count} more {what}",
            Lines = open ? [$"Folds {hidden.Count} back into a summary"]
                : [string.Join(", ", hidden.Take(3).Select(w => w.Name)) + (hidden.Count > 3 ? " …" : "")],
            Data = { ["Members"] = string.Join(", ", hidden.Select(w => w.Name)) },
        };
    }

    /// <summary>True for a "N more resources" (or "Show fewer") group shape, which the app opens and closes on click.</summary>
    public static bool IsGroupId(string id) =>
        id.StartsWith("node:workloads:", StringComparison.Ordinal) || id.StartsWith("node:exposed:", StringComparison.Ordinal);

    /// <summary>The ids a subnet's "N more resources" groups get, whether or not the subnet has any.</summary>
    public static string[] GroupIds(string subnetId) => [$"node:exposed:{Key(subnetId)}", $"node:workloads:{Key(subnetId)}"];

    private sealed record Workload(string Id, List<NetworkInterface> Nics)
    {
        public string Kind => Nics[0].VirtualMachineId is not null ? "vm" : Nics[0].PrivateEndpointId is not null ? "private-endpoint" : "nic";
        public bool Exposed => Nics.Any(n => n.PublicIpIds.Count > 0);
        public string Name => Kind == "nic" ? Nics[0].Name : ResourceIds.NameOf(Id);
        public int Rank => Kind switch { "vm" => 0, "private-endpoint" => 1, _ => 2 };
    }

    /// <summary>The line a VM with a public IP and no NSG on its NIC or subnet gets, under a warning outline.</summary>
    public const string NoNsgLine = "public IP with no NSG";

    /// <summary>VMs, private endpoints and other resources drawn in a subnet before the rest are summed up.</summary>
    public const int MaxWorkloads = 4;
    public const int MaxExposedNics = 3;

    public static string WafText(ApplicationGateway a, Inventory inv)
    {
        var waf = AppGatewayWaf.Of(a, inv);
        return waf.State switch
        {
            AppGatewayWafState.None => waf.Partial ? "no WAF on some listeners" : "no WAF",
            AppGatewayWafState.NotRead => $"WAF policy {waf.PolicyName}",
            _ when waf.PolicyName is null => $"WAF {(a.WafMode.Length > 0 ? a.WafMode.ToLowerInvariant() : "on")}",
            _ => $"WAF policy {waf.PolicyName} ({(waf.State == AppGatewayWafState.Off ? "off" : waf.State.ToString().ToLowerInvariant())})",
        };
    }

    private static List<string> SubnetLines(Subnet sn, SubnetPaths? sp)
    {
        var lines = new List<string> { sn.Prefix };
        if (sn.NetworkSecurityGroupId is not null) lines.Add(ResourceIds.NameOf(sn.NetworkSecurityGroupId) + (sn.RouteTableId is null ? " · no UDR" : ""));
        else if (!NetworkIndex.PlatformSubnets.Contains(sn.Name)) lines.Add("no NSG" + (sn.RouteTableId is null ? " · no UDR" : ""));
        if (sp is not null && !NetworkIndex.PlatformSubnets.Contains(sn.Name))
            lines.Add(EgressText(sp.Internet));
        if (sp?.InternetPath.NsgVerdict?.StartsWith("Deny") == true && !NetworkIndex.PlatformSubnets.Contains(sn.Name)) lines.Add("NSG denies internet");
        if (sp?.PolicyCheck == "Bypass") lines.Add("bypasses firewall");
        return lines;
    }

    private static string EgressText(InternetEgress e) => e switch
            {
                InternetEgress.AzureFirewall => "0/0 → firewall",
                InternetEgress.NatGateway => "0/0 → NAT gateway",
                InternetEgress.NativeInternet => "0/0 → internet",
                InternetEgress.ThirdPartyNva => "0/0 → NVA",
                InternetEgress.ExternalAppliance => "0/0 → external appliance",
                InternetEgress.ForcedTunnelVpn or InternetEgress.ForcedTunnelExpressRoute => "0/0 → on-premises",
                InternetEgress.VirtualWanSecuredHub => "0/0 → secured hub",
                InternetEgress.Blocked => "internet blocked",
                InternetEgress.InstancePublicIp => "0/0 → instance public IPs",
                InternetEgress.LoadBalancerOutbound => "0/0 → load balancer SNAT",
                InternetEgress.NoOutbound => "private subnet, no outbound",
                _ => "",
            };

    private static string NameOrNone(string? id) => id is null ? "" : ResourceIds.NameOf(id);
    private static string Short(string prefix) => prefix == "0.0.0.0/0" ? "0/0" : prefix;

    private static string ExternalReason(Snapshot snap, string id, LayoutOptions o)
    {
        if (!id.StartsWith('/')) return "outside scope";
        var reference = snap.Inventory.ExternalReferences.FirstOrDefault(e => e.Id.Equals(id, StringComparison.OrdinalIgnoreCase)
            || id.StartsWith(e.Id + "/", StringComparison.OrdinalIgnoreCase));
        if (reference is { NotReadable: true }) return $"not readable: {reference.Reason}";
        var sub = ResourceIds.SubscriptionOf(id);
        var known = snap.Inventory.Subscriptions.FirstOrDefault(s => s.Id.Equals(sub, StringComparison.OrdinalIgnoreCase));
        return known is not null ? $"in {known.Name} (other page)" : $"subscription {sub[..Math.Min(8, sub.Length)]}…, not scanned";
    }

    public static string IconForId(string id)
    {
        var t = ResourceIds.TypeOf(id).ToLowerInvariant();
        return t switch
        {
            "virtualnetworks" => "vnet",
            "azurefirewalls" => "firewall",
            "virtualnetworkgateways" => "vnet-gateway",
            "natgateways" => "nat",
            "virtualhubs" => "vwan-hub",
            "expressroutecircuits" => "expressroute",
            _ => id.StartsWith("external:") ? "nic" : "subnet",
        };
    }
}
