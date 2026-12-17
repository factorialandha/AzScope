namespace AzScope.Core.Layout;

/// <summary>
/// What a click on the diagram highlights: the shapes and connectors to draw bold, with everything else dimmed.
/// Shared by the app and the interactive HTML export (which mirrors these rules in its script).
/// </summary>
public sealed class DiagramFocus
{
    public HashSet<string> Shapes { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Connectors { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The shape or connector that was clicked.</summary>
    public string TargetId { get; init; } = "";
    public bool IsConnector { get; init; }

    /// <summary>
    /// An item and all its connections. A subnet brings its traced paths (internet, on-premises, east-west); a VM or other
    /// resource inside a subnet brings that subnet's paths, since its traffic follows them; anything else brings the lines
    /// that start or end at it or inside it. The shapes at the far end of each line are highlighted too.
    /// </summary>
    public static DiagramFocus? ForShape(Diagram d, string shapeId)
    {
        if (d.Find(shapeId) is not { } s) return null;
        var f = new DiagramFocus { TargetId = s.Id };
        var inside = Descendants(d, s);
        // A gateway brings its tunnels and their lines to on-premises.
        foreach (var t in d.Shapes.Where(x => x.Kind == ShapeKind.Tunnel && x.Data.TryGetValue("Gateway", out var g) && g.Equals(s.Id, StringComparison.OrdinalIgnoreCase)))
            inside.Add(t.Id);
        string? pathSubnet = s.Kind == ShapeKind.Subnet ? s.ResourceId ?? s.Id
            : s.Kind is ShapeKind.Workload or ShapeKind.ExposedNic && s.ParentId is { } p && d.Find(p) is { Kind: ShapeKind.Subnet } parent ? parent.ResourceId ?? parent.Id
            : null;
        foreach (var c in d.Connectors)
        {
            bool touches = inside.Contains(c.FromId) || inside.Contains(c.ToId);
            bool onPath = pathSubnet is not null && c.Layer != DiagramLayer.Peering && c.SubnetIds.Contains(pathSubnet);
            if (touches || onPath) f.Add(c);
        }
        f.Shapes.Add(s.Id);
        // A firewall or gateway and the subnet that hosts it light each other up.
        if (s.Data.TryGetValue("HostSubnet", out var host)) f.Shapes.Add(host);
        foreach (var x in d.Shapes.Where(x => x.Data.TryGetValue("HostSubnet", out var h) && h.Equals(s.Id, StringComparison.OrdinalIgnoreCase)))
            f.Shapes.Add(x.Id);
        return f;
    }

    /// <summary>
    /// One line and the two shapes it joins. An inbound DNAT line brings its whole path, from where the traffic comes in,
    /// through the firewall, to the end point (subnet, VM or on-premises): with one line per rule, both lines of that rule;
    /// grouped, the line from the internet and every line on from that firewall (or, from an onward line, the line in).
    /// </summary>
    public static DiagramFocus? ForConnector(Diagram d, string connectorId)
    {
        var c = d.Connectors.FirstOrDefault(x => x.Id.Equals(connectorId, StringComparison.OrdinalIgnoreCase));
        if (c is null) return null;
        var f = new DiagramFocus { TargetId = c.Id, IsConnector = true };
        f.Add(c);
        if (c.Layer == DiagramLayer.Inbound)
            foreach (var x in d.Connectors.Where(x => x.Layer == DiagramLayer.Inbound && !ReferenceEquals(x, c)))
                if (c.DnatRule is not null ? c.DnatRule.Equals(x.DnatRule, StringComparison.OrdinalIgnoreCase)
                    : x.DnatRule is null && (x.FromId.Equals(c.ToId, StringComparison.OrdinalIgnoreCase) || x.ToId.Equals(c.FromId, StringComparison.OrdinalIgnoreCase)))
                    f.Add(x);
        return f;
    }

    private void Add(DiagramConnector c)
    {
        Connectors.Add(c.Id);
        Shapes.Add(c.FromId);
        Shapes.Add(c.ToId);
    }

    private static HashSet<string> Descendants(Diagram d, DiagramShape root)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { root.Id };
        bool grew = true;
        while (grew)
        {
            grew = false;
            foreach (var s in d.Shapes)
                if (s.ParentId is { } p && set.Contains(p) && set.Add(s.Id)) grew = true;
        }
        return set;
    }

    /// <summary>
    /// The shapes to draw at full strength: the highlighted ones and every box they sit in. The rest are dimmed;
    /// renderers never dim subscription and VNet boxes, which are only backgrounds.
    /// </summary>
    public HashSet<string> Lit(Diagram d) => WithParents(d, Shapes);

    /// <summary>What to draw at full strength with no click: a focus's lit shapes, else the view's emphasis (Security), else everything.</summary>
    public static HashSet<string>? LitFor(Diagram d, DiagramFocus? focus) =>
        focus?.Lit(d) ?? (d.Emphasized is { } e ? WithParents(d, e) : null);

    /// <summary>The given shapes and every box they sit in.</summary>
    public static HashSet<string> WithParents(Diagram d, IEnumerable<string> shapes)
    {
        var lit = new HashSet<string>(shapes, StringComparer.OrdinalIgnoreCase);
        var byId = d.Shapes.GroupBy(x => x.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var id in lit.ToList())
            for (var cur = byId.GetValueOrDefault(id); cur?.ParentId is { } p && byId.TryGetValue(p, out var parent); cur = parent)
                lit.Add(parent.Id);
        return lit;
    }

    /// <summary>Line weight and strength under a focus; with none, every line is drawn the same.</summary>
    public static (bool On, double Width, double Opacity) Emphasis(DiagramConnector c, DiagramFocus? focus)
    {
        if (focus is null) return (false, 2.25, 0.95);
        return focus.Connectors.Contains(c.Id) ? (true, focus.IsConnector ? 4.5 : 3.5, 1.0) : (false, 1.5, 0.18);
    }

    /// <summary>Opacity for a shape under a focus.</summary>
    public static double ShapeOpacity(DiagramShape s, HashSet<string>? lit) =>
        lit is null || s.Kind is ShapeKind.Subscription or ShapeKind.Vnet or ShapeKind.ExternalColumn or ShapeKind.EdgeGroup || lit.Contains(s.Id) ? 1.0 : 0.35;
}
