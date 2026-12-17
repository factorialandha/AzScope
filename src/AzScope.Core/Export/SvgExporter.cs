using System.Globalization;
using System.Security;
using System.Text;
using AzScope.Core.Layout;

namespace AzScope.Core.Export;

/// <summary>Renders a <see cref="Diagram"/> to a standalone SVG with embedded icons.</summary>
public static class SvgExporter
{
    /// <param name="focus">A clicked item or line to draw bold, with the rest dimmed (as the app shows it).</param>
    /// <param name="interactive">Tags shapes and connectors with data attributes for the interactive HTML export.</param>
    public static string Render(Diagram d, ISet<DiagramLayer>? hidden = null, DiagramFocus? focus = null, bool interactive = false)
    {
        var lit = DiagramFocus.LitFor(d, focus);
        static string F(double v) => v.ToString("0.#", CultureInfo.InvariantCulture);
        static string E(string s) => SecurityElement.Escape(s) ?? "";
        // Interactive only: where a shape sits and what it is inside, so the page can move it (with its lines) when dragged.
        string Geo(DiagramShape s) => $" data-p=\"{E(s.ParentId ?? "")}\" data-b=\"{F(s.X)} {F(s.Y)} {F(s.W)} {F(s.H)}\"";
        var sb = new StringBuilder();
        double titleH = 56;
        sb.Append($"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 {F(-titleH)} {F(d.Width)} {F(d.Height + titleH + 40)}\" width=\"{F(d.Width)}\" height=\"{F(d.Height + titleH + 40)}\" font-family=\"{ExportPalette.Font}, sans-serif\">");
        sb.Append($"<rect x=\"0\" y=\"{F(-titleH)}\" width=\"{F(d.Width)}\" height=\"{F(d.Height + titleH + 40)}\" fill=\"#FAFAFA\"/>");
        sb.Append("<defs>");
        foreach (var l in Enum.GetValues<DiagramLayer>())
            sb.Append($"<marker id=\"m-{l}\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\"><path d=\"M0,0 L10,5 L0,10 z\" fill=\"{ExportPalette.For(l)}\"/></marker>");
        sb.Append("</defs>");
        sb.Append($"<text x=\"16\" y=\"{F(-titleH + 24)}\" font-size=\"18\" font-weight=\"600\" fill=\"{ExportPalette.Text}\">{E(d.Title)}</text>");
        sb.Append($"<text x=\"16\" y=\"{F(-titleH + 44)}\" font-size=\"12\" fill=\"{ExportPalette.Text2}\">{E(d.Subtitle)}</text>");

        foreach (var s in d.Shapes)
        {
            switch (s.Kind)
            {
                case ShapeKind.Subscription when DiagramLayout.IsFolded(s):
                case ShapeKind.Vnet when DiagramLayout.IsFolded(s):
                    // A folded spoke (only the app folds them; images keep what is on screen): a card with its summary.
                    if (interactive) sb.Append($"<g class=\"ct\" data-id=\"{E(s.Id)}\" data-kind=\"Folded\"{Geo(s)}>");
                    var foldDash = s.Kind == ShapeKind.Subscription ? " stroke-dasharray=\"6 4\"" : "";
                    sb.Append($"<rect x=\"{F(s.X)}\" y=\"{F(s.Y)}\" width=\"{F(s.W)}\" height=\"{F(s.H)}\" rx=\"6\" fill=\"{(s.Warning ? ExportPalette.WarnSoft : ExportPalette.Panel)}\" stroke=\"{(s.Warning ? ExportPalette.Warn : ExportPalette.Text2)}\" stroke-width=\"1.25\"{foldDash}/>");
                    Icon(sb, s, s.X + 12, s.Y + 10, 20);
                    sb.Append($"<text x=\"{F(s.X + 38)}\" y=\"{F(s.Y + 25)}\" font-size=\"13\" font-weight=\"600\" fill=\"{ExportPalette.Text}\">{E(s.Label)}</text>");
                    double fy = s.Y + 44;
                    foreach (var line in s.Lines)
                    {
                        sb.Append($"<text x=\"{F(s.X + 38)}\" y=\"{F(fy)}\" font-size=\"11\" fill=\"{(line.Contains("bypass") ? ExportPalette.Warn : ExportPalette.Text2)}\">{E(line)}</text>");
                        fy += 16;
                    }
                    if (interactive) sb.Append($"<rect class=\"hdl\" x=\"{F(s.X)}\" y=\"{F(s.Y)}\" width=\"{F(s.W)}\" height=\"{F(s.H)}\" fill=\"transparent\"/></g>");
                    break;
                case ShapeKind.Subscription:
                case ShapeKind.ExternalColumn:
                case ShapeKind.EdgeGroup:
                    if (interactive) sb.Append($"<g class=\"ct\" data-id=\"{E(s.Id)}\" data-kind=\"{s.Kind}\"{Geo(s)}>");
                    sb.Append($"<rect x=\"{F(s.X)}\" y=\"{F(s.Y)}\" width=\"{F(s.W)}\" height=\"{F(s.H)}\" rx=\"6\" fill=\"none\" stroke=\"{ExportPalette.Text2}\" stroke-width=\"1.25\" stroke-dasharray=\"6 4\"/>");
                    if (interactive) sb.Append("<g class=\"hc\">");
                    Icon(sb, s, s.X + 12, s.Y + 10, 20);
                    sb.Append($"<text x=\"{F(s.X + (s.Icon is null ? 12 : 38))}\" y=\"{F(s.Y + 25)}\" font-size=\"13\" font-weight=\"600\" fill=\"{ExportPalette.Text}\">{E(s.Label)}</text>");
                    if (interactive) Handle(s, 34);
                    break;
                case ShapeKind.Vnet:
                    if (interactive) sb.Append($"<g class=\"ct\" data-id=\"{E(s.Id)}\" data-kind=\"{s.Kind}\"{Geo(s)}>");
                    sb.Append($"<rect x=\"{F(s.X)}\" y=\"{F(s.Y)}\" width=\"{F(s.W)}\" height=\"{F(s.H)}\" rx=\"6\" fill=\"{ExportPalette.Muted}\" stroke=\"{ExportPalette.Border}\" stroke-width=\"1.25\"/>");
                    if (interactive) sb.Append("<g class=\"hc\">");
                    Icon(sb, s, s.X + 12, s.Y + 10, 20);
                    sb.Append($"<text x=\"{F(s.X + 38)}\" y=\"{F(s.Y + 25)}\" font-size=\"12.5\" font-weight=\"600\" fill=\"{ExportPalette.Text}\">{E(s.Label)}</text>");
                    if (interactive) Handle(s, DiagramLayout.HeaderH);
                    break;
                case ShapeKind.Subnet:
                    if (interactive) sb.Append($"<g class=\"sn sh\" data-id=\"{E(s.Id)}\" data-kind=\"{s.Kind}\" tabindex=\"0\" role=\"button\" aria-label=\"Subnet {E(s.Label)}: trace paths\"{Geo(s)}>");
                    else if (lit is not null) sb.Append($"<g opacity=\"{F(DiagramFocus.ShapeOpacity(s, lit))}\">");
                    bool hl = focus is not null && focus.Shapes.Contains(s.Id);
                    sb.Append($"<rect x=\"{F(s.X)}\" y=\"{F(s.Y)}\" width=\"{F(s.W)}\" height=\"{F(s.H)}\" rx=\"4\" fill=\"{(s.Warning ? ExportPalette.WarnSoft : ExportPalette.Panel)}\" stroke=\"{(hl ? "#2563EB" : s.Warning ? ExportPalette.Warn : ExportPalette.Text2)}\" stroke-width=\"{(hl ? 2.5 : 1)}\"/>");
                    if (interactive) sb.Append("<g class=\"hc\">");
                    Icon(sb, s, s.X + 10, s.Y + 10, 18);
                    sb.Append($"<text x=\"{F(s.X + 34)}\" y=\"{F(s.Y + 24)}\" font-size=\"12.5\" font-weight=\"600\" fill=\"{ExportPalette.Text}\">{E(s.Label)}</text>");
                    double ly = s.Y + 42;
                    foreach (var line in s.Lines)
                    {
                        var color = line is "bypasses firewall" ? ExportPalette.Warn : ExportPalette.Text2;
                        sb.Append($"<text x=\"{F(s.X + 12)}\" y=\"{F(ly)}\" font-size=\"11\" fill=\"{color}\">{E(line)}</text>");
                        ly += 15;
                    }
                    if (interactive) sb.Append("</g>");
                    if (interactive || lit is not null) sb.Append("</g>");
                    break;
                default:
                    // Every item can be clicked to highlight it and its connections; one inside a subnet also shows that subnet.
                    var inSubnet = s.ParentId is { } pid && d.Find(pid) is { Kind: ShapeKind.Subnet } ? pid : "";
                    if (interactive) sb.Append($"<g class=\"sh\" data-id=\"{E(s.Id)}\" data-kind=\"{s.Kind}\" data-subnet=\"{E(inSubnet)}\" data-host=\"{E(s.Data.GetValueOrDefault("HostSubnet") ?? "")}\" data-gateway=\"{E(s.Data.GetValueOrDefault("Gateway") ?? "")}\" tabindex=\"0\" role=\"button\" aria-label=\"{E(s.Label)}: highlight connections\"{Geo(s)}>");
                    else if (lit is not null) sb.Append($"<g opacity=\"{F(DiagramFocus.ShapeOpacity(s, lit))}\">");
                    bool shl = focus is not null && focus.Shapes.Contains(s.Id);
                    var stroke = shl ? "#2563EB" : s.Warning ? ExportPalette.Warn : s.External ? ExportPalette.Text2 : ExportPalette.Text;
                    var dash = s.External ? " stroke-dasharray=\"5 3\"" : "";
                    sb.Append($"<rect x=\"{F(s.X)}\" y=\"{F(s.Y)}\" width=\"{F(s.W)}\" height=\"{F(s.H)}\" rx=\"4\" fill=\"{(s.Warning ? ExportPalette.WarnSoft : ExportPalette.Panel)}\" stroke=\"{stroke}\" stroke-width=\"{(shl ? 2.5 : 1.1)}\"{dash}/>");
                    if (interactive) sb.Append("<g class=\"hc\">");
                    double iconSize = s.H >= 60 ? 28 : 20;
                    Icon(sb, s, s.X + 8, s.Y + (s.H >= 60 ? 10 : (s.H - iconSize) / 2), iconSize);
                    double tx = s.X + iconSize + 16;
                    sb.Append($"<text x=\"{F(tx)}\" y=\"{F(s.Y + (s.H >= 60 ? 24 : 15))}\" font-size=\"12\" font-weight=\"600\" fill=\"{ExportPalette.Text}\">{E(s.Label)}</text>");
                    double y2 = s.Y + (s.H >= 60 ? 40 : 28);
                    foreach (var line in s.Lines)
                    {
                        sb.Append($"<text x=\"{F(tx)}\" y=\"{F(y2)}\" font-size=\"10.5\" fill=\"{ExportPalette.Text2}\">{E(line)}</text>");
                        y2 += 14;
                    }
                    if (interactive) sb.Append("</g>");
                    if (interactive || lit is not null) sb.Append("</g>");
                    break;
            }
        }

        foreach (var c in d.Connectors)
        {
            if (hidden?.Contains(c.Layer) == true) continue;
            var a = d.Find(c.FromId); var b = d.Find(c.ToId);
            if (a is null || b is null) continue;
            if (c.Points.Count < 2) continue;
            // A focused item or line is drawn bold and everything else fades (same as the app).
            var (on, width, opacity) = DiagramFocus.Emphasis(c, focus);
            var color = ExportPalette.For(c.Layer);
            var dash = c.Dashed ? " stroke-dasharray=\"7 5\"" : "";
            var marker = c.Layer == DiagramLayer.Peering ? "" : $" marker-end=\"url(#m-{c.Layer})\"";
            if (interactive)
            {
                sb.Append($"<g class=\"cn\" data-id=\"{E(c.Id)}\" data-from=\"{E(c.FromId)}\" data-to=\"{E(c.ToId)}\" data-layer=\"{c.Layer}\" data-subnets=\"{E(string.Join(' ', c.SubnetIds.Select(DiagramLayout.Key)))}\" data-pts=\"{string.Join(' ', c.Points.Select(p => $"{F(p.X)},{F(p.Y)}"))}\"{(c.DnatRule is { } rule ? $" data-rule=\"{E(rule)}\"" : "")}>");
                // A wide invisible stroke makes the line easy to click.
                sb.Append($"<path class=\"hit\" d=\"{DiagramLayout.PathData(c.Points)}\" fill=\"none\" stroke=\"transparent\" stroke-width=\"12\"/>");
                if (c.Details.Count > 0) sb.Append($"<title>{E(string.Join("\n", new[] { c.Label }.Where(x => x.Length > 0).Concat(c.Details)))}</title>");
            }
            sb.Append($"<path d=\"{DiagramLayout.PathData(c.Points)}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"{F(width)}\" opacity=\"{F(opacity)}\"{dash}{marker}/>");
            if (c.Label.Length > 0)
                sb.Append($"<text x=\"{F(c.LabelX)}\" y=\"{F(c.LabelY + 4)}\" font-size=\"10.5\" font-weight=\"{(on ? 600 : 500)}\" text-anchor=\"middle\" fill=\"{color}\" opacity=\"{F(focus is null ? 1 : on ? 1 : 0.3)}\" paint-order=\"stroke\" stroke=\"#FAFAFA\" stroke-width=\"3\">{E(c.Label)}</text>");
            if (interactive) sb.Append("</g>");
        }

        // Legend
        double lx = 16, lyy = d.Height + 10;
        foreach (var l in Enum.GetValues<DiagramLayer>())
        {
            sb.Append($"<line x1=\"{F(lx)}\" y1=\"{F(lyy)}\" x2=\"{F(lx + 22)}\" y2=\"{F(lyy)}\" stroke=\"{ExportPalette.For(l)}\" stroke-width=\"3\"/>");
            sb.Append($"<text x=\"{F(lx + 28)}\" y=\"{F(lyy + 4)}\" font-size=\"11\" fill=\"{ExportPalette.Text2}\">{ExportPalette.LayerName(l)}</text>");
            lx += 140;
        }
        sb.Append($"<text x=\"{F(lx)}\" y=\"{F(lyy + 4)}\" font-size=\"11\" fill=\"{ExportPalette.Text2}\">Solid: active path · Dashed: standby, bypass or not connected · Dashed box: subscription</text>");
        sb.Append("</svg>");
        return sb.ToString();

        // A box's title strip: the page lets you drag the box (and everything in it) by it. Closes the header and the box.
        void Handle(DiagramShape s, double h) =>
            sb.Append($"</g><rect class=\"hdl\" x=\"{F(s.X)}\" y=\"{F(s.Y)}\" width=\"{F(s.W)}\" height=\"{F(Math.Min(h, s.H))}\" fill=\"transparent\"/></g>");
    }

    private static void Icon(StringBuilder sb, DiagramShape s, double x, double y, double size)
    {
        if (s.Icon is null || Icons.DataUri(s.Icon) is not { } uri) return;
        sb.Append(CultureInfo.InvariantCulture, $"<image href=\"{uri}\" x=\"{x:0.#}\" y=\"{y:0.#}\" width=\"{size:0.#}\" height=\"{size:0.#}\"/>");
    }

    /// <summary>Picks the facing sides of two boxes for a connector.</summary>
    public static (double, double, double, double) Anchors(DiagramShape a, DiagramShape b)
    {
        if (b.X >= a.X + a.W) return (a.X + a.W, a.CenterY, b.X, b.CenterY);
        if (a.X >= b.X + b.W) return (a.X, a.CenterY, b.X + b.W, b.CenterY);
        if (b.Y >= a.Y + a.H) return (a.CenterX, a.Y + a.H, b.CenterX, b.Y);
        if (a.Y >= b.Y + b.H) return (a.CenterX, a.Y, b.CenterX, b.Y + b.H);
        // Nested (e.g. firewall inside hub subnet to a spoke in another column): use left/right edges.
        return a.CenterX <= b.CenterX ? (a.X + a.W, a.CenterY, b.X, b.CenterY) : (a.X, a.CenterY, b.X + b.W, b.CenterY);
    }
}
