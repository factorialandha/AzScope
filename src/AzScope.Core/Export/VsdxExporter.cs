using System.Globalization;
using System.IO.Compression;
using System.Security;
using System.Text;
using AzScope.Core.Layout;
using AzScope.Core.Model;

namespace AzScope.Core.Export;

/// <summary>
/// Writes a native Visio .vsdx (Open Packaging XML), not a picture (R-VIS-1):
/// an overview page plus a page per subscription (R-VIS-5), nested subscription/VNet/subnet
/// containers with resource ids as shape data (R-VIS-3), resource icons (R-VIS-2), and dynamic
/// connectors glued to shapes on a layer per path type (R-VIS-4). Output is byte-for-byte
/// deterministic for the same snapshot (R-VIS-6).
/// </summary>
public static class VsdxExporter
{
    private const string NsMain = "http://schemas.microsoft.com/office/visio/2012/main";
    private const string NsRel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    private const string RelPage = "http://schemas.microsoft.com/visio/2010/relationships/page";
    private const string RelMaster = "http://schemas.microsoft.com/visio/2010/relationships/master";
    private const string RelImage = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image";
    private const double Dpi = 96, TitleH = 64, LegendH = 48;
    private static readonly DateTime FixedTime = new(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    public sealed record Page(string Name, Diagram Diagram);

    public static List<Page> Pages(Snapshot snap)
    {
        var pages = new List<Page> { new("Overview", DiagramLayout.Build(snap, new LayoutOptions { Title = $"Overview: {DiagramLayout.Topology(snap.Inventory)}" })) };
        foreach (var sub in snap.Inventory.Subscriptions.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ThenBy(s => s.Id))
        {
            if (!snap.Inventory.VirtualNetworks.Any(v => v.SubscriptionId.Equals(sub.Id, StringComparison.OrdinalIgnoreCase))) continue;
            var name = Sanitize(sub.Name.Length > 0 ? sub.Name : sub.Id);
            pages.Add(new(name, DiagramLayout.Build(snap, new LayoutOptions { Subscriptions = new(StringComparer.OrdinalIgnoreCase) { sub.Id }, Title = $"Subscription {sub.Name}" })));
        }
        return pages;
    }

    public static void Write(Snapshot snap, string path)
    {
        using var fs = File.Create(path);
        Write(snap, fs);
    }

    public static void Write(Snapshot snap, Stream output)
    {
        var pages = Pages(snap);
        using var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true);

        // Media: one PNG per icon actually used.
        var usedIcons = pages.SelectMany(p => p.Diagram.Shapes).Select(s => s.Icon).Where(i => i is not null && Icons.Png(i) is not null)
            .Select(i => i!).Distinct().OrderBy(i => i, StringComparer.Ordinal).ToList();
        foreach (var icon in usedIcons) Entry(zip, $"visio/media/{icon}.png", Icons.Png(icon)!);

        var ct = new StringBuilder();
        ct.Append("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">");
        ct.Append("<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Default Extension=\"png\" ContentType=\"image/png\"/>");
        ct.Append("<Override PartName=\"/visio/document.xml\" ContentType=\"application/vnd.ms-visio.drawing.main+xml\"/>");
        ct.Append("<Override PartName=\"/visio/masters/masters.xml\" ContentType=\"application/vnd.ms-visio.masters+xml\"/>");
        ct.Append("<Override PartName=\"/visio/masters/master1.xml\" ContentType=\"application/vnd.ms-visio.master+xml\"/>");
        ct.Append("<Override PartName=\"/visio/pages/pages.xml\" ContentType=\"application/vnd.ms-visio.pages+xml\"/>");
        for (int i = 1; i <= pages.Count; i++) ct.Append($"<Override PartName=\"/visio/pages/page{i}.xml\" ContentType=\"application/vnd.ms-visio.page+xml\"/>");
        ct.Append("<Override PartName=\"/visio/windows.xml\" ContentType=\"application/vnd.ms-visio.windows+xml\"/>");
        ct.Append("<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>");
        ct.Append("<Override PartName=\"/docProps/app.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/>");
        ct.Append("</Types>");
        Entry(zip, "[Content_Types].xml", ct.ToString());

        Entry(zip, "_rels/.rels", Rels(
            ("rId1", "http://schemas.microsoft.com/visio/2010/relationships/document", "visio/document.xml"),
            ("rId2", "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties", "docProps/core.xml"),
            ("rId3", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties", "docProps/app.xml")));

        var title = $"Azure network: {snap.Meta.Scope.Describe()}";
        Entry(zip, "docProps/core.xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:dcterms=\"http://purl.org/dc/terms/\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">" +
            $"<dc:title>{X(title)}</dc:title><dc:creator>{X(snap.Meta.ScannedBy)}</dc:creator><dc:description>{X($"Snapshot {snap.Meta.TakenAt:O}")}</dc:description>" +
            $"<dcterms:created xsi:type=\"dcterms:W3CDTF\">{snap.Meta.TakenAt.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}</dcterms:created></cp:coreProperties>");
        Entry(zip, "docProps/app.xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\"><Application>AzScope</Application><Template></Template></Properties>");

        Entry(zip, "visio/document.xml", DocumentXml());
        Entry(zip, "visio/_rels/document.xml.rels", Rels(
            ("rId1", "http://schemas.microsoft.com/visio/2010/relationships/masters", "masters/masters.xml"),
            ("rId2", "http://schemas.microsoft.com/visio/2010/relationships/pages", "pages/pages.xml"),
            ("rId3", "http://schemas.microsoft.com/visio/2010/relationships/windows", "windows.xml")));
        Entry(zip, "visio/windows.xml",
            $"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Windows xmlns=\"{NsMain}\" xmlns:r=\"{NsRel}\" ClientWidth=\"1600\" ClientHeight=\"900\"><Window ID=\"0\" WindowType=\"Drawing\" WindowState=\"1073741824\" ViewScale=\"-1\" ViewCenterX=\"0\" ViewCenterY=\"0\" Page=\"0\"><ShowRulers>1</ShowRulers><ShowGrid>0</ShowGrid><ShowPageBreaks>0</ShowPageBreaks><ShowGuides>1</ShowGuides><ShowConnectionPoints>1</ShowConnectionPoints><GlueSettings>9</GlueSettings><SnapSettings>65847</SnapSettings><SnapExtensions>34</SnapExtensions><DynamicGridEnabled>0</DynamicGridEnabled><TabSplitterPos>0.5</TabSplitterPos></Window></Windows>");

        Entry(zip, "visio/masters/masters.xml",
            $"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Masters xmlns=\"{NsMain}\" xmlns:r=\"{NsRel}\" xml:space=\"preserve\">" +
            "<Master ID=\"1\" NameU=\"Dynamic connector\" IsCustomNameU=\"0\" Name=\"Dynamic connector\" IsCustomName=\"0\" Prompt=\"This connector automatically routes between the shapes it connects.\" IconSize=\"1\" AlignName=\"2\" MatchByName=\"1\" IconUpdate=\"0\" UniqueID=\"{002A9108-0000-0000-8E40-00608CF305B2}\" BaseID=\"{F7290A45-E3AD-11D2-AE4F-006008C9F5A9}\" PatternFlags=\"0\" Hidden=\"0\" MasterType=\"2\">" +
            "<PageSheet LineStyle=\"0\" FillStyle=\"0\" TextStyle=\"0\"><Cell N=\"PageWidth\" V=\"1\"/><Cell N=\"PageHeight\" V=\"1\"/><Cell N=\"PageScale\" V=\"1\" U=\"IN_F\"/><Cell N=\"DrawingScale\" V=\"1\" U=\"IN_F\"/></PageSheet><Rel r:id=\"rId1\"/></Master></Masters>");
        Entry(zip, "visio/masters/_rels/masters.xml.rels", Rels(("rId1", RelMaster, "master1.xml")));
        Entry(zip, "visio/masters/master1.xml", MasterXml());

        var pagesXml = new StringBuilder();
        pagesXml.Append($"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Pages xmlns=\"{NsMain}\" xmlns:r=\"{NsRel}\" xml:space=\"preserve\">");
        var pageRels = new List<(string, string, string)>();
        for (int i = 0; i < pages.Count; i++)
        {
            var d = pages[i].Diagram;
            double w = In(d.Width), h = In(d.Height + TitleH + LegendH);
            pagesXml.Append($"<Page ID=\"{i}\" NameU=\"{X(pages[i].Name)}\" Name=\"{X(pages[i].Name)}\" ViewScale=\"-1\" ViewCenterX=\"{N(w / 2)}\" ViewCenterY=\"{N(h / 2)}\">");
            pagesXml.Append("<PageSheet LineStyle=\"0\" FillStyle=\"0\" TextStyle=\"0\">");
            pagesXml.Append($"<Cell N=\"PageWidth\" V=\"{N(w)}\"/><Cell N=\"PageHeight\" V=\"{N(h)}\"/><Cell N=\"ShdwOffsetX\" V=\"0.125\"/><Cell N=\"ShdwOffsetY\" V=\"-0.125\"/>");
            pagesXml.Append("<Cell N=\"PageScale\" V=\"1\" U=\"IN_F\"/><Cell N=\"DrawingScale\" V=\"1\" U=\"IN_F\"/><Cell N=\"DrawingSizeType\" V=\"3\"/><Cell N=\"DrawingScaleType\" V=\"0\"/><Cell N=\"InhibitSnap\" V=\"0\"/>");
            pagesXml.Append("<Cell N=\"PrintPageOrientation\" V=\"2\"/><Cell N=\"RouteStyle\" V=\"16\"/><Cell N=\"LineRouteExt\" V=\"2\"/><Cell N=\"PageLayoutRouteStyle\" V=\"16\"/>");
            pagesXml.Append("<Section N=\"Layer\">");
            int li = 0;
            foreach (var l in Enum.GetValues<DiagramLayer>())
                pagesXml.Append($"<Row IX=\"{li++}\"><Cell N=\"Name\" V=\"{X(ExportPalette.LayerName(l))}\"/><Cell N=\"Color\" V=\"255\"/><Cell N=\"Status\" V=\"0\"/><Cell N=\"Visible\" V=\"1\"/><Cell N=\"Print\" V=\"1\"/><Cell N=\"Active\" V=\"0\"/><Cell N=\"Lock\" V=\"0\"/><Cell N=\"Snap\" V=\"1\"/><Cell N=\"Glue\" V=\"1\"/><Cell N=\"NameUniv\" V=\"{X(ExportPalette.LayerName(l))}\"/><Cell N=\"ColorTrans\" V=\"0\"/></Row>");
            pagesXml.Append($"<Row IX=\"{li}\"><Cell N=\"Name\" V=\"Resources\"/><Cell N=\"Color\" V=\"255\"/><Cell N=\"Status\" V=\"0\"/><Cell N=\"Visible\" V=\"1\"/><Cell N=\"Print\" V=\"1\"/><Cell N=\"Active\" V=\"0\"/><Cell N=\"Lock\" V=\"0\"/><Cell N=\"Snap\" V=\"1\"/><Cell N=\"Glue\" V=\"1\"/><Cell N=\"NameUniv\" V=\"Resources\"/><Cell N=\"ColorTrans\" V=\"0\"/></Row>");
            pagesXml.Append("</Section></PageSheet>");
            pagesXml.Append($"<Rel r:id=\"rId{i + 1}\"/></Page>");
            pageRels.Add(($"rId{i + 1}", RelPage, $"page{i + 1}.xml"));

            var (xml, images) = PageXml(snap, d, h, usedIcons);
            Entry(zip, $"visio/pages/page{i + 1}.xml", xml);
            var rels = new List<(string, string, string)> { ("rId1", RelMaster, "../masters/master1.xml") };
            rels.AddRange(images.Select(img => ($"rIdImg_{img}", RelImage, $"../media/{img}.png")));
            Entry(zip, $"visio/pages/_rels/page{i + 1}.xml.rels", Rels([.. rels]));
        }
        pagesXml.Append("</Pages>");
        Entry(zip, "visio/pages/pages.xml", pagesXml.ToString());
        Entry(zip, "visio/pages/_rels/pages.xml.rels", Rels([.. pageRels]));
    }

    private static (string Xml, List<string> Images) PageXml(Snapshot snap, Diagram d, double pageH, List<string> icons)
    {
        var sb = new StringBuilder();
        sb.Append($"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><PageContents xmlns=\"{NsMain}\" xmlns:r=\"{NsRel}\" xml:space=\"preserve\"><Shapes>");
        var ids = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        int next = 1;
        foreach (var s in d.Shapes) ids[s.Id] = next++;
        var iconIds = d.Shapes.Where(s => s.Icon is not null && icons.Contains(s.Icon)).ToDictionary(s => s.Id, _ => next++, StringComparer.OrdinalIgnoreCase);
        var usedImages = new SortedSet<string>(StringComparer.Ordinal);
        int resourcesLayer = Enum.GetValues<DiagramLayer>().Length;

        // Children per container, for Visio container relationships.
        var members = d.Shapes.Where(s => s.ParentId is not null).GroupBy(s => s.ParentId!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        double Y(double py) => pageH - In(py + TitleH);

        // Title block (R-VIS-5): title, scope, snapshot time, scanning user.
        int titleId = next++;
        sb.Append($"<Shape ID=\"{titleId}\" Type=\"Shape\" LineStyle=\"0\" FillStyle=\"0\" TextStyle=\"0\" NameU=\"Title\">");
        Xform(sb, 0.2 + In(900) / 2, pageH - In(TitleH) / 2, In(900), In(TitleH) - 0.1);
        sb.Append("<Cell N=\"LinePattern\" V=\"0\"/><Cell N=\"FillPattern\" V=\"0\"/><Cell N=\"VerticalAlign\" V=\"0\"/><Cell N=\"LayerMember\" V=\"" + resourcesLayer + "\"/>");
        sb.Append("<Section N=\"Character\"><Row IX=\"0\"><Cell N=\"Size\" V=\"0.1666666666666667\" U=\"PT\"/><Cell N=\"Style\" V=\"1\"/><Cell N=\"Color\" V=\"#18181b\"/></Row><Row IX=\"1\"><Cell N=\"Size\" V=\"0.125\" U=\"PT\"/><Cell N=\"Style\" V=\"0\"/><Cell N=\"Color\" V=\"#52525b\"/></Row></Section>");
        sb.Append("<Section N=\"Paragraph\"><Row IX=\"0\"><Cell N=\"HorzAlign\" V=\"0\"/></Row></Section>");
        sb.Append($"<Text><cp IX=\"0\"/>{X(d.Title)}\n<cp IX=\"1\"/>{X(d.Subtitle)}</Text></Shape>");

        foreach (var s in d.Shapes)
        {
            int id = ids[s.Id];
            double w = In(s.W), h = In(s.H), cx = In(s.X) + w / 2, cy = Y(s.Y) - h / 2;
            sb.Append($"<Shape ID=\"{id}\" Type=\"Shape\" LineStyle=\"0\" FillStyle=\"0\" TextStyle=\"0\" NameU=\"{X(Truncate(s.Label, 60))}\">");
            Xform(sb, cx, cy, w, h);
            var (fill, line, dashed, weight) = s.Kind switch
            {
                ShapeKind.Subscription or ShapeKind.ExternalColumn or ShapeKind.EdgeGroup => ("none", ExportPalette.Text2, true, 0.0138889),
                ShapeKind.Vnet => (ExportPalette.Muted, ExportPalette.Border, false, 0.0138889),
                ShapeKind.Subnet => (s.Warning ? ExportPalette.WarnSoft : ExportPalette.Panel, s.Warning ? ExportPalette.Warn : ExportPalette.Text2, false, 0.0104167),
                _ => (ExportPalette.Panel, s.External ? ExportPalette.Text2 : ExportPalette.Text, s.External, 0.0104167),
            };
            sb.Append(fill == "none" ? "<Cell N=\"FillPattern\" V=\"0\"/>" : $"<Cell N=\"FillForegnd\" V=\"{fill}\"/><Cell N=\"FillPattern\" V=\"1\"/>");
            sb.Append($"<Cell N=\"LineColor\" V=\"{line}\"/><Cell N=\"LineWeight\" V=\"{N(weight)}\" U=\"PT\"/><Cell N=\"LinePattern\" V=\"{(dashed ? 2 : 1)}\"/><Cell N=\"Rounding\" V=\"0.04\"/>");
            sb.Append($"<Cell N=\"LayerMember\" V=\"{resourcesLayer}\"/>");
            // Text at the top-left, leaving room for the icon.
            double iconSpace = s.Icon is null ? 0.08 : In(IconSize(s)) + 0.14;
            sb.Append($"<Cell N=\"VerticalAlign\" V=\"0\"/><Cell N=\"LeftMargin\" V=\"{N(iconSpace)}\" U=\"PT\"/><Cell N=\"TopMargin\" V=\"0.07\" U=\"PT\"/><Cell N=\"RightMargin\" V=\"0.06\" U=\"PT\"/><Cell N=\"BottomMargin\" V=\"0.04\" U=\"PT\"/>");
            if (s.IsContainer)
            {
                sb.Append("<Section N=\"User\">");
                sb.Append("<Row N=\"msvStructureType\"><Cell N=\"Value\" V=\"Container\" U=\"STR\"/></Row>");
                sb.Append("<Row N=\"msvSDContainerMargin\"><Cell N=\"Value\" V=\"0.125\" U=\"DL\"/></Row>");
                sb.Append("<Row N=\"msvSDContainerResize\"><Cell N=\"Value\" V=\"1\"/></Row>");
                sb.Append("</Section>");
                if (members.TryGetValue(s.Id, out var kids))
                {
                    var refs = kids.Select(k => ids[k.Id]).Concat(kids.Where(k => iconIds.ContainsKey(k.Id)).Select(k => iconIds[k.Id]));
                    if (iconIds.TryGetValue(s.Id, out var own)) refs = refs.Append(own);
                    sb.Append($"<Cell N=\"Relationships\" V=\"0\" F=\"SUM(DEPENDSON(1,{string.Join(",", refs.Select(r => $"Sheet.{r}!SheetRef()"))}))\"/>");
                }
            }
            else if (s.ParentId is not null && ids.TryGetValue(s.ParentId, out var parentId))
            {
                sb.Append($"<Cell N=\"Relationships\" V=\"0\" F=\"SUM(DEPENDSON(4,Sheet.{parentId}!SheetRef()))\"/>");
            }
            // Shape data: traceable back to Azure (R-VIS-3).
            var data = new List<(string, string, string)>();
            if (s.ResourceId is not null) data.Add(("ResourceId", "Resource id", s.ResourceId));
            data.Add(("Kind", "Kind", s.Kind.ToString()));
            foreach (var kv in s.Data.OrderBy(k => k.Key, StringComparer.Ordinal)) data.Add((kv.Key, kv.Key, kv.Value));
            sb.Append("<Section N=\"Property\">");
            foreach (var (n, label, v) in data)
                sb.Append($"<Row N=\"{X(n)}\"><Cell N=\"Value\" V=\"{X(v)}\" U=\"STR\"/><Cell N=\"Prompt\" V=\"\"/><Cell N=\"Label\" V=\"{X(label)}\"/><Cell N=\"Format\" V=\"\"/><Cell N=\"SortKey\" V=\"\"/><Cell N=\"Type\" V=\"0\"/><Cell N=\"Invisible\" V=\"0\"/><Cell N=\"Verify\" V=\"0\"/><Cell N=\"DataLinked\" V=\"0\"/><Cell N=\"LangID\" V=\"en-US\"/><Cell N=\"Calendar\" V=\"0\"/></Row>");
            sb.Append("</Section>");
            sb.Append("<Section N=\"Connection\"><Row IX=\"0\"><Cell N=\"X\" V=\"0\" F=\"Width*0\"/><Cell N=\"Y\" V=\"" + N(h / 2) + "\" F=\"Height*0.5\"/></Row><Row IX=\"1\"><Cell N=\"X\" V=\"" + N(w) + "\" F=\"Width*1\"/><Cell N=\"Y\" V=\"" + N(h / 2) + "\" F=\"Height*0.5\"/></Row><Row IX=\"2\"><Cell N=\"X\" V=\"" + N(w / 2) + "\" F=\"Width*0.5\"/><Cell N=\"Y\" V=\"" + N(h) + "\" F=\"Height*1\"/></Row><Row IX=\"3\"><Cell N=\"X\" V=\"" + N(w / 2) + "\" F=\"Width*0.5\"/><Cell N=\"Y\" V=\"0\" F=\"Height*0\"/></Row></Section>");
            sb.Append("<Section N=\"Character\"><Row IX=\"0\"><Cell N=\"Size\" V=\"" + N(s.IsContainer ? 0.125 : 0.1111111) + "\" U=\"PT\"/><Cell N=\"Style\" V=\"1\"/><Cell N=\"Color\" V=\"#18181b\"/><Cell N=\"Font\" V=\"Segoe UI\"/></Row><Row IX=\"1\"><Cell N=\"Size\" V=\"0.0972222\" U=\"PT\"/><Cell N=\"Style\" V=\"0\"/><Cell N=\"Color\" V=\"#52525b\"/><Cell N=\"Font\" V=\"Segoe UI\"/></Row></Section>");
            sb.Append("<Section N=\"Paragraph\"><Row IX=\"0\"><Cell N=\"HorzAlign\" V=\"0\"/></Row></Section>");
            Rect(sb, w, h);
            var body = s.Kind is ShapeKind.Subscription or ShapeKind.Vnet or ShapeKind.ExternalColumn or ShapeKind.EdgeGroup ? "" : string.Join("\n", s.Lines);
            sb.Append($"<Text><cp IX=\"0\"/>{X(s.Label)}{(body.Length > 0 ? $"\n<cp IX=\"1\"/>{X(body)}" : "")}</Text>");
            sb.Append("</Shape>");
        }

        // Icons as foreign (image) shapes, members of the shape's container.
        foreach (var s in d.Shapes.Where(s => iconIds.ContainsKey(s.Id)))
        {
            double size = In(IconSize(s));
            double ix = In(s.X) + 0.07 + size / 2, iy = Y(s.Y) - 0.07 - size / 2;
            usedImages.Add(s.Icon!);
            sb.Append($"<Shape ID=\"{iconIds[s.Id]}\" Type=\"Foreign\" LineStyle=\"0\" FillStyle=\"0\" TextStyle=\"0\" NameU=\"Icon.{iconIds[s.Id]}\">");
            Xform(sb, ix, iy, size, size);
            sb.Append($"<Cell N=\"ImgOffsetX\" V=\"0\" F=\"ImgWidth*0\"/><Cell N=\"ImgOffsetY\" V=\"0\" F=\"ImgHeight*0\"/><Cell N=\"ImgWidth\" V=\"{N(size)}\" F=\"Width*1\"/><Cell N=\"ImgHeight\" V=\"{N(size)}\" F=\"Height*1\"/>");
            sb.Append($"<Cell N=\"LinePattern\" V=\"0\"/><Cell N=\"FillForegnd\" V=\"#FFFFFF\"/><Cell N=\"FillForegndTrans\" V=\"1\"/><Cell N=\"FillBkgndTrans\" V=\"1\"/><Cell N=\"FillPattern\" V=\"0\"/><Cell N=\"LayerMember\" V=\"{resourcesLayer}\"/>");
            sb.Append($"<Cell N=\"Relationships\" V=\"0\" F=\"SUM(DEPENDSON(4,Sheet.{ids[s.Id]}!SheetRef()))\"/>");
            sb.Append($"<ForeignData ForeignType=\"Bitmap\" CompressionType=\"PNG\"><Rel r:id=\"rIdImg_{s.Icon}\"/></ForeignData></Shape>");
        }

        // Dynamic connectors glued to their shapes (R-VIS-4).
        var connects = new StringBuilder();
        foreach (var c in d.Connectors)
        {
            var a = d.Find(c.FromId); var b = d.Find(c.ToId);
            if (a is null || b is null) continue;
            int id = next++;
            var (x1, y1, x2, y2) = SvgExporter.Anchors(a, b);
            double bx = In(x1), by = Y(y1), ex = In(x2), ey = Y(y2);
            int layer = (int)c.Layer;
            var color = ExportPalette.For(c.Layer);
            sb.Append($"<Shape ID=\"{id}\" Type=\"Shape\" Master=\"1\" LineStyle=\"0\" FillStyle=\"0\" TextStyle=\"0\" NameU=\"Dynamic connector.{id}\" Name=\"Dynamic connector.{id}\">");
            sb.Append($"<Cell N=\"PinX\" V=\"{N((bx + ex) / 2)}\" F=\"Inh\"/><Cell N=\"PinY\" V=\"{N((by + ey) / 2)}\" F=\"Inh\"/>");
            sb.Append($"<Cell N=\"Width\" V=\"{N(ex - bx)}\" F=\"Inh\"/><Cell N=\"Height\" V=\"{N(ey - by)}\" F=\"Inh\"/>");
            sb.Append($"<Cell N=\"LocPinX\" V=\"{N((ex - bx) / 2)}\" F=\"Inh\"/><Cell N=\"LocPinY\" V=\"{N((ey - by) / 2)}\" F=\"Inh\"/>");
            sb.Append($"<Cell N=\"BeginX\" V=\"{N(bx)}\" F=\"_WALKGLUE(BegTrigger,EndTrigger,WalkPreference)\"/><Cell N=\"BeginY\" V=\"{N(by)}\" F=\"_WALKGLUE(BegTrigger,EndTrigger,WalkPreference)\"/>");
            sb.Append($"<Cell N=\"EndX\" V=\"{N(ex)}\" F=\"_WALKGLUE(EndTrigger,BegTrigger,WalkPreference)\"/><Cell N=\"EndY\" V=\"{N(ey)}\" F=\"_WALKGLUE(EndTrigger,BegTrigger,WalkPreference)\"/>");
            sb.Append($"<Cell N=\"BegTrigger\" V=\"2\" F=\"_XFTRIGGER(Sheet.{ids[a.Id]}!EventXFMod)\"/><Cell N=\"EndTrigger\" V=\"2\" F=\"_XFTRIGGER(Sheet.{ids[b.Id]}!EventXFMod)\"/>");
            sb.Append($"<Cell N=\"LineColor\" V=\"{color}\"/><Cell N=\"LineWeight\" V=\"0.02777777777777778\" U=\"PT\"/><Cell N=\"LinePattern\" V=\"{(c.Dashed ? 2 : 1)}\"/>");
            sb.Append($"<Cell N=\"EndArrow\" V=\"{(c.Layer == DiagramLayer.Peering ? 0 : 4)}\"/><Cell N=\"EndArrowSize\" V=\"2\"/>");
            sb.Append($"<Cell N=\"LayerMember\" V=\"{layer}\"/>");
            sb.Append("<Cell N=\"ShapeRouteStyle\" V=\"16\"/><Cell N=\"ConLineRouteExt\" V=\"2\"/>");
            sb.Append($"<Section N=\"Character\"><Row IX=\"0\"><Cell N=\"Size\" V=\"0.0972222\" U=\"PT\"/><Cell N=\"Color\" V=\"{color}\"/><Cell N=\"Font\" V=\"Segoe UI\"/></Row></Section>");
            sb.Append("<Section N=\"Property\">");
            sb.Append($"<Row N=\"Layer\"><Cell N=\"Value\" V=\"{X(ExportPalette.LayerName(c.Layer))}\" U=\"STR\"/><Cell N=\"Label\" V=\"Path type\"/><Cell N=\"Type\" V=\"0\"/></Row>");
            sb.Append($"<Row N=\"Subnets\"><Cell N=\"Value\" V=\"{X(string.Join(" ", c.SubnetIds.OrderBy(x => x, StringComparer.Ordinal).Select(ResourceIds.NameOf)))}\" U=\"STR\"/><Cell N=\"Label\" V=\"Subnets on this path\"/><Cell N=\"Type\" V=\"0\"/></Row>");
            sb.Append("</Section>");
            sb.Append("<Section N=\"Geometry\" IX=\"0\"><Cell N=\"NoFill\" V=\"1\"/><Cell N=\"NoLine\" V=\"0\"/><Cell N=\"NoShow\" V=\"0\"/><Cell N=\"NoSnap\" V=\"0\"/><Cell N=\"NoQuickDrag\" V=\"0\"/>");
            sb.Append($"<Row T=\"MoveTo\" IX=\"1\"><Cell N=\"X\" V=\"0\"/><Cell N=\"Y\" V=\"0\"/></Row><Row T=\"LineTo\" IX=\"2\"><Cell N=\"X\" V=\"{N(ex - bx)}\"/><Cell N=\"Y\" V=\"{N(ey - by)}\"/></Row></Section>");
            sb.Append(c.Label.Length > 0 ? $"<Text>{X(c.Label)}</Text>" : "");
            sb.Append("</Shape>");
            connects.Append($"<Connect FromSheet=\"{id}\" FromCell=\"BeginX\" FromPart=\"9\" ToSheet=\"{ids[a.Id]}\" ToCell=\"PinX\" ToPart=\"3\"/>");
            connects.Append($"<Connect FromSheet=\"{id}\" FromCell=\"EndX\" FromPart=\"12\" ToSheet=\"{ids[b.Id]}\" ToCell=\"PinX\" ToPart=\"3\"/>");
        }

        // Legend
        int legendId = next++;
        double legendY = In(LegendH) / 2;
        sb.Append($"<Shape ID=\"{legendId}\" Type=\"Shape\" LineStyle=\"0\" FillStyle=\"0\" TextStyle=\"0\" NameU=\"Legend\">");
        Xform(sb, 0.2 + In(1100) / 2, legendY, In(1100), In(LegendH) - 0.1);
        sb.Append($"<Cell N=\"LinePattern\" V=\"0\"/><Cell N=\"FillPattern\" V=\"0\"/><Cell N=\"LayerMember\" V=\"{resourcesLayer}\"/>");
        int ci = 0;
        sb.Append("<Section N=\"Character\">");
        foreach (var l in Enum.GetValues<DiagramLayer>())
            sb.Append($"<Row IX=\"{ci++}\"><Cell N=\"Size\" V=\"0.1111111\" U=\"PT\"/><Cell N=\"Style\" V=\"1\"/><Cell N=\"Color\" V=\"{ExportPalette.For(l)}\"/></Row>");
        sb.Append($"<Row IX=\"{ci}\"><Cell N=\"Size\" V=\"0.1111111\" U=\"PT\"/><Cell N=\"Color\" V=\"#52525b\"/></Row></Section>");
        sb.Append("<Section N=\"Paragraph\"><Row IX=\"0\"><Cell N=\"HorzAlign\" V=\"0\"/></Row></Section><Text>");
        ci = 0;
        foreach (var l in Enum.GetValues<DiagramLayer>()) sb.Append($"<cp IX=\"{ci++}\"/>━ {X(ExportPalette.LayerName(l))}    ");
        sb.Append($"<cp IX=\"{ci}\"/>Solid: active path · Dashed: standby, bypass or not connected · Each path type is a Visio layer</Text></Shape>");

        sb.Append("</Shapes>");
        if (connects.Length > 0) sb.Append("<Connects>").Append(connects).Append("</Connects>");
        sb.Append("</PageContents>");
        return (sb.ToString(), usedImages.ToList());
    }

    private static double IconSize(DiagramShape s) => s.Kind switch
    {
        ShapeKind.Subscription or ShapeKind.Vnet or ShapeKind.ExternalColumn or ShapeKind.EdgeGroup => 20,
        ShapeKind.Subnet => 18,
        _ => s.H >= 60 ? 28 : 20,
    };

    private static void Xform(StringBuilder sb, double pinX, double pinY, double w, double h)
    {
        sb.Append($"<Cell N=\"PinX\" V=\"{N(pinX)}\"/><Cell N=\"PinY\" V=\"{N(pinY)}\"/><Cell N=\"Width\" V=\"{N(w)}\"/><Cell N=\"Height\" V=\"{N(h)}\"/>");
        sb.Append($"<Cell N=\"LocPinX\" V=\"{N(w / 2)}\" F=\"Width*0.5\"/><Cell N=\"LocPinY\" V=\"{N(h / 2)}\" F=\"Height*0.5\"/><Cell N=\"Angle\" V=\"0\"/><Cell N=\"FlipX\" V=\"0\"/><Cell N=\"FlipY\" V=\"0\"/><Cell N=\"ResizeMode\" V=\"0\"/>");
    }

    private static void Rect(StringBuilder sb, double w, double h) =>
        sb.Append("<Section N=\"Geometry\" IX=\"0\"><Cell N=\"NoFill\" V=\"0\"/><Cell N=\"NoLine\" V=\"0\"/><Cell N=\"NoShow\" V=\"0\"/><Cell N=\"NoSnap\" V=\"0\"/><Cell N=\"NoQuickDrag\" V=\"0\"/>" +
                  $"<Row T=\"MoveTo\" IX=\"1\"><Cell N=\"X\" V=\"0\" F=\"Width*0\"/><Cell N=\"Y\" V=\"0\" F=\"Height*0\"/></Row>" +
                  $"<Row T=\"LineTo\" IX=\"2\"><Cell N=\"X\" V=\"{N(w)}\" F=\"Width*1\"/><Cell N=\"Y\" V=\"0\" F=\"Height*0\"/></Row>" +
                  $"<Row T=\"LineTo\" IX=\"3\"><Cell N=\"X\" V=\"{N(w)}\" F=\"Width*1\"/><Cell N=\"Y\" V=\"{N(h)}\" F=\"Height*1\"/></Row>" +
                  $"<Row T=\"LineTo\" IX=\"4\"><Cell N=\"X\" V=\"0\" F=\"Width*0\"/><Cell N=\"Y\" V=\"{N(h)}\" F=\"Height*1\"/></Row>" +
                  "<Row T=\"LineTo\" IX=\"5\"><Cell N=\"X\" V=\"0\" F=\"Geometry1.X1\"/><Cell N=\"Y\" V=\"0\" F=\"Geometry1.Y1\"/></Row></Section>");

    private static string MasterXml() =>
        $"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><MasterContents xmlns=\"{NsMain}\" xmlns:r=\"{NsRel}\" xml:space=\"preserve\"><Shapes>" +
        "<Shape ID=\"5\" Type=\"Shape\" LineStyle=\"0\" FillStyle=\"0\" TextStyle=\"0\">" +
        "<Cell N=\"PinX\" V=\"0.5\" F=\"GUARD((BeginX+EndX)/2)\"/><Cell N=\"PinY\" V=\"0.5\" F=\"GUARD((BeginY+EndY)/2)\"/>" +
        "<Cell N=\"Width\" V=\"1\" F=\"GUARD(EndX-BeginX)\"/><Cell N=\"Height\" V=\"0\" F=\"GUARD(EndY-BeginY)\"/>" +
        "<Cell N=\"LocPinX\" V=\"0.5\" F=\"GUARD(Width*0.5)\"/><Cell N=\"LocPinY\" V=\"0\" F=\"GUARD(Height*0.5)\"/>" +
        "<Cell N=\"Angle\" V=\"0\"/><Cell N=\"FlipX\" V=\"0\"/><Cell N=\"FlipY\" V=\"0\"/><Cell N=\"ResizeMode\" V=\"0\"/>" +
        "<Cell N=\"BeginX\" V=\"0\"/><Cell N=\"BeginY\" V=\"0\"/><Cell N=\"EndX\" V=\"1\"/><Cell N=\"EndY\" V=\"0\"/>" +
        "<Cell N=\"ObjType\" V=\"2\"/><Cell N=\"NoAlignBox\" V=\"1\"/><Cell N=\"OneD\" V=\"1\"/><Cell N=\"GlueType\" V=\"2\"/><Cell N=\"WalkPreference\" V=\"0\"/>" +
        "<Cell N=\"BegTrigger\" V=\"0\"/><Cell N=\"EndTrigger\" V=\"0\"/><Cell N=\"ShapeRouteStyle\" V=\"16\"/><Cell N=\"ConLineRouteExt\" V=\"2\"/><Cell N=\"ShapeSplittable\" V=\"1\"/>" +
        "<Cell N=\"LineWeight\" V=\"0.01041666666666667\" U=\"PT\"/><Cell N=\"LinePattern\" V=\"1\"/><Cell N=\"EndArrow\" V=\"4\"/><Cell N=\"FillPattern\" V=\"0\"/>" +
        "<Cell N=\"TxtPinX\" V=\"0.5\" F=\"SETATREF(Controls.TextPosition)\"/><Cell N=\"TxtPinY\" V=\"0\" F=\"SETATREF(Controls.TextPosition.Y)\"/><Cell N=\"TxtWidth\" V=\"1.5\"/><Cell N=\"TxtHeight\" V=\"0.25\"/><Cell N=\"TxtLocPinX\" V=\"0.75\" F=\"TxtWidth*0.5\"/><Cell N=\"TxtLocPinY\" V=\"0.125\" F=\"TxtHeight*0.5\"/>" +
        "<Section N=\"Control\"><Row N=\"TextPosition\"><Cell N=\"X\" V=\"0.5\"/><Cell N=\"Y\" V=\"0\"/><Cell N=\"XDyn\" V=\"0.5\" F=\"Controls.TextPosition\"/><Cell N=\"YDyn\" V=\"0\" F=\"Controls.TextPosition.Y\"/><Cell N=\"XCon\" V=\"5\"/><Cell N=\"YCon\" V=\"0\"/><Cell N=\"CanGlue\" V=\"0\"/><Cell N=\"Prompt\" V=\"Reposition Text\"/></Row></Section>" +
        "<Section N=\"Geometry\" IX=\"0\"><Cell N=\"NoFill\" V=\"1\"/><Cell N=\"NoLine\" V=\"0\"/><Cell N=\"NoShow\" V=\"0\"/><Cell N=\"NoSnap\" V=\"0\"/><Cell N=\"NoQuickDrag\" V=\"0\"/>" +
        "<Row T=\"MoveTo\" IX=\"1\"><Cell N=\"X\" V=\"0\"/><Cell N=\"Y\" V=\"0\"/></Row><Row T=\"LineTo\" IX=\"2\"><Cell N=\"X\" V=\"1\"/><Cell N=\"Y\" V=\"0\"/></Row></Section>" +
        "</Shape></Shapes></MasterContents>";

    private static string DocumentXml() =>
        $"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><VisioDocument xmlns=\"{NsMain}\" xmlns:r=\"{NsRel}\" xml:space=\"preserve\">" +
        "<DocumentSettings TopPage=\"0\" DefaultTextStyle=\"0\" DefaultLineStyle=\"0\" DefaultFillStyle=\"0\" DefaultGuideStyle=\"0\"><GlueSettings>9</GlueSettings><SnapSettings>65847</SnapSettings><SnapExtensions>34</SnapExtensions><SnapAngles/><DynamicGridEnabled>0</DynamicGridEnabled><ProtectStyles>0</ProtectStyles><ProtectShapes>0</ProtectShapes><ProtectMasters>0</ProtectMasters><ProtectBkgnds>0</ProtectBkgnds></DocumentSettings>" +
        "<Colors><ColorEntry IX=\"0\" RGB=\"#000000\"/><ColorEntry IX=\"1\" RGB=\"#FFFFFF\"/></Colors>" +
        "<FaceNames><FaceName NameU=\"Segoe UI\" UnicodeRanges=\"-469750017 -1040178053 9 0\" CharSets=\"536871359 0\" Panose=\"2 11 5 2 4 2 4 2 2 3\" Flags=\"325\"/><FaceName NameU=\"Calibri\" UnicodeRanges=\"-469750017 -1073732485 9 0\" CharSets=\"536871071 0\" Panose=\"2 15 5 2 2 2 4 3 2 4\" Flags=\"325\"/></FaceNames>" +
        "<StyleSheets><StyleSheet ID=\"0\" NameU=\"No Style\" IsCustomNameU=\"1\" Name=\"No Style\" IsCustomName=\"1\">" +
        "<Cell N=\"EnableLineProps\" V=\"1\"/><Cell N=\"EnableFillProps\" V=\"1\"/><Cell N=\"EnableTextProps\" V=\"1\"/><Cell N=\"HideForApply\" V=\"0\"/>" +
        "<Cell N=\"LineWeight\" V=\"0.01041666666666667\"/><Cell N=\"LineColor\" V=\"0\"/><Cell N=\"LinePattern\" V=\"1\"/><Cell N=\"Rounding\" V=\"0\"/><Cell N=\"EndArrowSize\" V=\"2\"/><Cell N=\"BeginArrow\" V=\"0\"/><Cell N=\"EndArrow\" V=\"0\"/><Cell N=\"LineCap\" V=\"0\"/><Cell N=\"BeginArrowSize\" V=\"2\"/><Cell N=\"LineColorTrans\" V=\"0\"/><Cell N=\"CompoundType\" V=\"0\"/>" +
        "<Cell N=\"FillForegnd\" V=\"1\"/><Cell N=\"FillBkgnd\" V=\"0\"/><Cell N=\"FillPattern\" V=\"1\"/><Cell N=\"ShdwForegnd\" V=\"0\"/><Cell N=\"ShdwPattern\" V=\"0\"/><Cell N=\"FillForegndTrans\" V=\"0\"/><Cell N=\"FillBkgndTrans\" V=\"0\"/><Cell N=\"ShdwForegndTrans\" V=\"0\"/><Cell N=\"ShapeShdwType\" V=\"0\"/><Cell N=\"ShapeShdwOffsetX\" V=\"0\"/><Cell N=\"ShapeShdwOffsetY\" V=\"0\"/><Cell N=\"ShapeShdwObliqueAngle\" V=\"0\"/><Cell N=\"ShapeShdwScaleFactor\" V=\"1\"/><Cell N=\"ShapeShdwBlur\" V=\"0\"/><Cell N=\"ShapeShdwShow\" V=\"0\"/>" +
        "<Cell N=\"LeftMargin\" V=\"0\"/><Cell N=\"RightMargin\" V=\"0\"/><Cell N=\"TopMargin\" V=\"0\"/><Cell N=\"BottomMargin\" V=\"0\"/><Cell N=\"VerticalAlign\" V=\"1\"/><Cell N=\"TextBkgnd\" V=\"0\"/><Cell N=\"DefaultTabStop\" V=\"0.5\"/><Cell N=\"TextDirection\" V=\"0\"/><Cell N=\"TextBkgndTrans\" V=\"0\"/>" +
        "<Section N=\"Character\"><Row IX=\"0\"><Cell N=\"Font\" V=\"Segoe UI\"/><Cell N=\"Color\" V=\"0\"/><Cell N=\"Style\" V=\"0\"/><Cell N=\"Case\" V=\"0\"/><Cell N=\"Pos\" V=\"0\"/><Cell N=\"FontScale\" V=\"1\"/><Cell N=\"Size\" V=\"0.1111111111111111\"/><Cell N=\"DblUnderline\" V=\"0\"/><Cell N=\"Overline\" V=\"0\"/><Cell N=\"Strikethru\" V=\"0\"/><Cell N=\"DoubleStrikethrough\" V=\"0\"/><Cell N=\"Letterspace\" V=\"0\"/><Cell N=\"ColorTrans\" V=\"0\"/><Cell N=\"LangID\" V=\"en-US\"/></Row></Section>" +
        "<Section N=\"Paragraph\"><Row IX=\"0\"><Cell N=\"IndFirst\" V=\"0\"/><Cell N=\"IndLeft\" V=\"0\"/><Cell N=\"IndRight\" V=\"0\"/><Cell N=\"SpLine\" V=\"-1.2\"/><Cell N=\"SpBefore\" V=\"0\"/><Cell N=\"SpAfter\" V=\"0\"/><Cell N=\"HorzAlign\" V=\"1\"/><Cell N=\"Bullet\" V=\"0\"/><Cell N=\"BulletStr\" V=\"\"/></Row></Section>" +
        "</StyleSheet></StyleSheets>" +
        "<DocumentSheet NameU=\"TheDoc\" IsCustomNameU=\"1\" Name=\"TheDoc\" IsCustomName=\"1\" LineStyle=\"0\" FillStyle=\"0\" TextStyle=\"0\"><Cell N=\"OutputFormat\" V=\"0\"/><Cell N=\"LockPreview\" V=\"0\"/><Cell N=\"AddMarkup\" V=\"0\"/><Cell N=\"ViewMarkup\" V=\"0\"/><Cell N=\"DocLockReplace\" V=\"0\"/><Cell N=\"NoCoauth\" V=\"0\"/><Cell N=\"DocLockDuplicatePage\" V=\"0\"/><Cell N=\"PreviewQuality\" V=\"0\"/><Cell N=\"PreviewScope\" V=\"0\"/><Cell N=\"DocLangID\" V=\"en-US\"/></DocumentSheet>" +
        "</VisioDocument>";

    private static string Rels(params (string Id, string Type, string Target)[] rels)
    {
        var sb = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">");
        foreach (var r in rels) sb.Append($"<Relationship Id=\"{r.Id}\" Type=\"{r.Type}\" Target=\"{r.Target}\"/>");
        return sb.Append("</Relationships>").ToString();
    }

    private static void Entry(ZipArchive zip, string name, string content) => Entry(zip, name, new UTF8Encoding(false).GetBytes(content));

    private static void Entry(ZipArchive zip, string name, byte[] content)
    {
        var e = zip.CreateEntry(name, CompressionLevel.Optimal);
        e.LastWriteTime = FixedTime;
        using var s = e.Open();
        s.Write(content);
    }

    private static double In(double px) => px / Dpi;
    private static string N(double v) => Math.Round(v, 6).ToString("0.######", CultureInfo.InvariantCulture);
    private static string X(string s) => SecurityElement.Escape(s) ?? "";
    private static string Truncate(string s, int n) => s.Length <= n ? s : s[..n];
    private static string Sanitize(string s) => new(s.Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' or ' ' or '.' ? ch : '-').Take(31).ToArray());
}
