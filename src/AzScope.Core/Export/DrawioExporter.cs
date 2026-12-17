using System.Globalization;
using System.Security;
using System.Text;
using AzScope.Core.Layout;
using AzScope.Core.Model;

namespace AzScope.Core.Export;

/// <summary>draw.io / diagrams.net export: same pages and layout as the Visio file, with shapes from draw.io's own built-in Azure library (supplied by draw.io, not shipped here).</summary>
public static class DrawioExporter
{
    public static string Render(Snapshot snap)
    {
        static string F(double v) => v.ToString("0.##", CultureInfo.InvariantCulture);
        static string E(string s) => SecurityElement.Escape(s) ?? "";
        var sb = new StringBuilder();
        sb.Append("<mxfile host=\"AzScope\" type=\"device\">");
        int pageNo = 0;
        foreach (var page in VsdxExporter.Pages(snap))
        {
            var d = page.Diagram;
            sb.Append($"<diagram id=\"page{++pageNo}\" name=\"{E(page.Name)}\"><mxGraphModel dx=\"1200\" dy=\"800\" grid=\"0\" gridSize=\"10\" guides=\"1\" tooltips=\"1\" connect=\"1\" arrows=\"1\" fold=\"1\" page=\"1\" pageScale=\"1\" pageWidth=\"{F(d.Width)}\" pageHeight=\"{F(d.Height + 120)}\" math=\"0\" shadow=\"0\"><root>");
            sb.Append("<mxCell id=\"0\"/><mxCell id=\"resources\" value=\"Resources\" parent=\"0\"/>");
            foreach (var l in Enum.GetValues<DiagramLayer>())
                sb.Append($"<mxCell id=\"layer-{l}\" value=\"{E(ExportPalette.LayerName(l))}\" parent=\"0\"/>");

            var ids = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int n = 0;
            foreach (var s in d.Shapes) ids[s.Id] = $"s{++n}";

            sb.Append($"<mxCell id=\"title\" value=\"{E($"<b>{E(d.Title)}</b><br>{E(d.Subtitle)}")}\" style=\"text;html=1;align=left;verticalAlign=top;fontSize=14;\" vertex=\"1\" parent=\"resources\"><mxGeometry x=\"16\" y=\"-60\" width=\"900\" height=\"50\" as=\"geometry\"/></mxCell>");

            foreach (var s in d.Shapes)
            {
                var parent = s.ParentId is not null && ids.TryGetValue(s.ParentId, out var pid) ? pid : "resources";
                var ps = s.ParentId is not null ? d.Find(s.ParentId) : null;
                double x = s.X - (ps?.X ?? 0), y = s.Y - (ps?.Y ?? 0);
                string style;
                string value;
                if (s.IsContainer)
                {
                    var (fill, stroke, dashed) = s.Kind switch
                    {
                        ShapeKind.Subscription or ShapeKind.ExternalColumn or ShapeKind.EdgeGroup => ("none", ExportPalette.Text2, 1),
                        ShapeKind.Vnet => (ExportPalette.Muted, ExportPalette.Border, 0),
                        _ => (s.Warning ? ExportPalette.WarnSoft : ExportPalette.Panel, s.Warning ? ExportPalette.Warn : ExportPalette.Text2, 0),
                    };
                    var icon = s.Icon is null ? "" : $"image={Icons.DrawioImage(s.Icon)};imageWidth=18;imageHeight=18;imageAlign=left;imageVerticalAlign=top;";
                    style = $"rounded=1;arcSize=3;absoluteArcSize=1;whiteSpace=wrap;html=1;container=1;collapsible=0;recursiveResize=0;fillColor={fill};strokeColor={stroke};dashed={dashed};verticalAlign=top;align=left;spacingLeft=30;spacingTop=4;fontSize=12;{icon}label;";
                    value = s.Kind == ShapeKind.Subnet ? $"<b>{E(s.Label)}</b><br><font color=\"{ExportPalette.Text2}\" style=\"font-size:11px\">{string.Join("<br>", s.Lines.Select(E))}</font>" : $"<b>{E(s.Label)}</b>";
                }
                else
                {
                    var icon = s.Icon is null ? "" : $"image={Icons.DrawioImage(s.Icon)};imageWidth=24;imageHeight=24;imageAlign=left;imageVerticalAlign=top;";
                    style = $"label;rounded=1;arcSize=6;whiteSpace=wrap;html=1;fillColor={ExportPalette.Panel};strokeColor={(s.External ? ExportPalette.Text2 : ExportPalette.Text)};dashed={(s.External ? 1 : 0)};verticalAlign=top;align=left;spacingLeft=34;spacingTop=2;fontSize=11;{icon}";
                    value = $"<b>{E(s.Label)}</b><br><font color=\"{ExportPalette.Text2}\">{string.Join("<br>", s.Lines.Select(E))}</font>";
                }
                // Resource id and data as draw.io custom properties (an <object> wrapper).
                sb.Append($"<object id=\"{ids[s.Id]}\" label=\"{E(value)}\"");
                if (s.ResourceId is not null) sb.Append($" resourceId=\"{E(s.ResourceId)}\"");
                foreach (var kv in s.Data.OrderBy(k => k.Key, StringComparer.Ordinal)) sb.Append($" {SafeAttr(kv.Key)}=\"{E(kv.Value)}\"");
                sb.Append($"><mxCell style=\"{E(style)}\" vertex=\"1\" parent=\"{parent}\"><mxGeometry x=\"{F(x)}\" y=\"{F(y)}\" width=\"{F(s.W)}\" height=\"{F(s.H)}\" as=\"geometry\"/></mxCell></object>");
            }

            int e = 0;
            foreach (var c in d.Connectors)
            {
                if (!ids.TryGetValue(c.FromId, out var src) || !ids.TryGetValue(c.ToId, out var dst)) continue;
                var color = ExportPalette.For(c.Layer);
                var style = $"edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;strokeColor={color};strokeWidth=2;fontColor={color};fontSize=10;dashed={(c.Dashed ? 1 : 0)};endArrow={(c.Layer == DiagramLayer.Peering ? "none" : "block")};labelBackgroundColor=#FFFFFF;";
                // The same route as the app and the SVG: where it leaves and enters each shape, and its corners.
                var a = d.Find(c.FromId)!; var b = d.Find(c.ToId)!;
                var points = "";
                if (c.Points.Count >= 2)
                {
                    var p0 = c.Points[0]; var pn = c.Points[^1];
                    style += $"exitX={F((p0.X - a.X) / a.W)};exitY={F((p0.Y - a.Y) / a.H)};exitDx=0;exitDy=0;entryX={F((pn.X - b.X) / b.W)};entryY={F((pn.Y - b.Y) / b.H)};entryDx=0;entryDy=0;";
                    if (c.Points.Count > 2)
                        points = "<Array as=\"points\">" + string.Concat(c.Points.Skip(1).Take(c.Points.Count - 2).Select(p => $"<mxPoint x=\"{F(p.X)}\" y=\"{F(p.Y)}\"/>")) + "</Array>";
                }
                sb.Append($"<mxCell id=\"e{++e}\" value=\"{E(E(c.Label))}\" style=\"{E(style)}\" edge=\"1\" parent=\"layer-{c.Layer}\" source=\"{src}\" target=\"{dst}\"><mxGeometry x=\"{F((c.LabelT - 0.5) * 2)}\" relative=\"1\" as=\"geometry\">{points}</mxGeometry></mxCell>");
            }
            sb.Append("</root></mxGraphModel></diagram>");
        }
        sb.Append("</mxfile>");
        return sb.ToString();
    }

    private static string SafeAttr(string k) => new(k.Where(char.IsLetterOrDigit).ToArray());
}
