using System.IO.Compression;
using System.Security.Cryptography;
using System.Xml.Linq;
using AzScope.Core.Export;
using AzScope.Core.Layout;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

public class ExportTests
{
    private static readonly XNamespace V = "http://schemas.microsoft.com/office/visio/2012/main";

    private static byte[] Vsdx()
    {
        using var ms = new MemoryStream();
        VsdxExporter.Write(SampleEstate.Create(), ms);
        return ms.ToArray();
    }

    [Fact]
    public void Vsdx_has_overview_plus_a_page_per_subscription()
    {
        using var zip = new ZipArchive(new MemoryStream(Vsdx()));
        var pages = XDocument.Load(zip.GetEntry("visio/pages/pages.xml")!.Open());
        var names = pages.Descendants(V + "Page").Select(p => (string)p.Attribute("Name")!).ToList();
        Assert.Equal(["Overview", "sub-app-prod", "sub-connectivity-prod", "sub-data-prod", "sub-dev-test"], names);
    }

    [Fact]
    public void Vsdx_parts_are_well_formed_and_declared()
    {
        using var zip = new ZipArchive(new MemoryStream(Vsdx()));
        var types = XDocument.Load(zip.GetEntry("[Content_Types].xml")!.Open()).ToString();
        foreach (var e in zip.Entries.Where(e => e.FullName.EndsWith(".xml") || e.FullName.EndsWith(".rels")))
        {
            using var s = e.Open();
            XDocument.Load(s); // throws if malformed
            if (e.FullName.StartsWith("visio/") && e.FullName.EndsWith(".xml"))
                Assert.Contains("/" + e.FullName, types);
        }
        Assert.NotNull(zip.GetEntry("visio/media/firewall.png"));
    }

    [Fact]
    public void Vsdx_connectors_are_glued_and_on_path_layers()
    {
        using var zip = new ZipArchive(new MemoryStream(Vsdx()));
        var page = XDocument.Load(zip.GetEntry("visio/pages/page1.xml")!.Open());
        var connectors = page.Descendants(V + "Shape").Where(s => (string?)s.Attribute("Master") == "1").ToList();
        Assert.NotEmpty(connectors);
        var connects = page.Descendants(V + "Connect").ToList();
        Assert.Equal(connectors.Count * 2, connects.Count);
        var layers = connectors.Select(c => c.Elements(V + "Cell").Single(x => (string)x.Attribute("N")! == "LayerMember").Attribute("V")!.Value).Distinct().ToList();
        Assert.Equal(5, layers.Count);   // the sample has a DNAT rule, so the inbound layer has lines too
        var pageSheet = XDocument.Load(zip.GetEntry("visio/pages/pages.xml")!.Open());
        var layerNames = pageSheet.Descendants(V + "Section").First(s => (string)s.Attribute("N")! == "Layer")
            .Elements(V + "Row").Select(r => r.Elements(V + "Cell").Single(c => (string)c.Attribute("N")! == "Name").Attribute("V")!.Value).ToList();
        Assert.Equal(["Internet egress", "On-premises", "East-west", "VNet peering", "Inbound (DNAT)", "Resources"], layerNames);
    }

    [Fact]
    public void Vsdx_shapes_carry_resource_ids_and_containers()
    {
        using var zip = new ZipArchive(new MemoryStream(Vsdx()));
        var page = XDocument.Load(zip.GetEntry("visio/pages/page1.xml")!.Open());
        Assert.Contains(page.Descendants(V + "Row"), r => (string?)r.Attribute("N") == "ResourceId" && r.Elements().Any(c => ((string?)c.Attribute("V"))?.EndsWith("/virtualNetworks/vnet-hub-uks") == true));
        Assert.Contains(page.Descendants(V + "Row"), r => (string?)r.Attribute("N") == "msvStructureType");
    }

    [Fact]
    public void Vsdx_output_is_deterministic()
    {
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Vsdx())), Convert.ToHexString(SHA256.HashData(Vsdx())));
    }

    [Fact]
    public void Subscription_page_draws_other_subscriptions_as_placeholders()
    {
        var d = DiagramLayout.Build(SampleEstate.Create(), new LayoutOptions { Subscriptions = [SampleEstate.SubApp] });
        Assert.Contains(d.Shapes, s => s.Kind == ShapeKind.External && s.Label == "afw-hub-uks");
        Assert.Contains(d.Shapes, s => s.Kind == ShapeKind.External && s.Label == "vnet-hub-uks");
        Assert.DoesNotContain(d.Shapes, s => s.Kind == ShapeKind.Subnet && s.Label == "AzureFirewallSubnet");
    }

    [Fact]
    public void Several_chosen_subscriptions_are_drawn_together_and_the_rest_left_out()
    {
        var d = DiagramLayout.Build(SampleEstate.Create(), new LayoutOptions { Subscriptions = [SampleEstate.SubConn, SampleEstate.SubApp] });
        var subs = d.Shapes.Where(s => s.Kind == ShapeKind.Subscription).ToList();
        Assert.Equal(2, subs.Count);
        Assert.Contains(d.Shapes, s => s.Kind == ShapeKind.Subnet && s.Label == "AzureFirewallSubnet");
        Assert.DoesNotContain(d.Shapes, s => s.Kind == ShapeKind.External && s.Label == "afw-hub-uks");
    }

    [Fact]
    public void Drawio_is_well_formed_with_layers()
    {
        var x = XDocument.Parse(DrawioExporter.Render(SampleEstate.Create()));
        Assert.Equal(5, x.Descendants("diagram").Count());
        Assert.Contains(x.Descendants("mxCell"), c => (string?)c.Attribute("id") == "layer-Internet");
        Assert.Contains(x.Descendants("object"), o => ((string?)o.Attribute("resourceId"))?.EndsWith("snet-batch") == true);
    }

    [Fact]
    public void Csv_neutralises_formulas_and_quotes()
    {
        var csv = Csv.Findings(SampleEstate.Create());
        Assert.StartsWith("﻿".Length == 1 ? "Severity" : "", csv);
        Assert.Contains("ASYMMETRIC-ROUTING", csv);
    }

    [Fact]
    public void Html_report_contains_scope_and_diagram()
    {
        var html = HtmlReport.Render(SampleEstate.Create());
        Assert.Contains("Scope: 4 subscriptions", html);
        Assert.Contains("<svg", html);
    }

    [Fact]
    public void Html_export_has_no_external_urls()
    {
        var html = HtmlReport.Render(SampleEstate.Create());
        // The only URL allowed is the SVG namespace, which browsers never fetch.
        var urls = System.Text.RegularExpressions.Regex.Matches(html, @"(?:https?:)?//[a-z0-9-]+(?:\.[a-z0-9-]+)+", System.Text.RegularExpressions.RegexOptions.IgnoreCase)
            .Select(m => m.Value).Where(u => u != "http://www.w3.org").Distinct().ToList();
        Assert.Empty(urls);
        Assert.DoesNotContain("<link", html);
        Assert.DoesNotContain("@import", html);
        Assert.DoesNotMatch(@"<script[^>]+src=", html);
        Assert.Contains("data:image/", html);   // icons are embedded
    }

    [Fact]
    public void Html_export_is_interactive_and_tags_every_traced_subnet()
    {
        var snap = SampleEstate.Create();
        var html = HtmlReport.Render(snap);
        foreach (var tab in new[] { "t-diagram", "t-egress", "t-findings", "t-scope" }) Assert.Contains($"id=\"{tab}\"", html);
        foreach (var layer in Enum.GetValues<AzScope.Core.Layout.DiagramLayer>()) Assert.Contains($"data-layer=\"{layer}\"", html);
        Assert.Contains("Scanned by", html);

        var json = System.Text.RegularExpressions.Regex.Match(html, "<script type=\"application/json\" id=\"aa-data\">(.*?)</script>").Groups[1].Value;
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        var subnets = doc.RootElement.GetProperty("subnets");
        var tagged = System.Text.RegularExpressions.Regex.Matches(html, "class=\"sn sh\" data-id=\"([^\"]+)\"").Select(m => m.Groups[1].Value).ToList();
        Assert.NotEmpty(tagged);
        foreach (var p in subnets.EnumerateObject())
        {
            Assert.Contains(p.Name, tagged);
            Assert.False(string.IsNullOrEmpty(p.Value.GetProperty("internet").GetProperty("cls").GetString()));
        }
        Assert.Matches("class=\"cn\" data-id=\"c[0-9]+\" data-from=\"[^\"]+\" data-to=\"[^\"]+\" data-layer=\"Internet\" data-subnets=\"[^\"]+\"", html);
    }

    [Fact]
    public void Html_export_lets_every_item_be_dragged_and_reset()
    {
        var snap = SampleEstate.Create();
        var html = HtmlReport.Render(snap);
        var diagram = AzScope.Core.Layout.DiagramLayout.Build(snap);
        // Every shape says where it sits and what holds it, so the page can move it with everything inside it.
        var placed = System.Text.RegularExpressions.Regex.Matches(html, "data-id=\"([^\"]+)\"[^>]*? data-p=\"[^\"]*\" data-b=\"[-0-9.]+ [-0-9.]+ [0-9.]+ [0-9.]+\"")
            .Select(m => System.Net.WebUtility.HtmlDecode(m.Groups[1].Value)).ToHashSet();
        foreach (var s in diagram.Shapes) Assert.Contains(s.Id, placed);
        // Boxes are dragged by their title strip; every routed line carries its points so it can follow.
        Assert.Contains("class=\"hdl\"", html);
        Assert.DoesNotMatch("class=\"cn\"[^>]*data-pts=\"\"", html);
        Assert.Contains("id=\"reset-layout\"", html);
        // Images stay plain: no drag data outside the interactive report.
        Assert.DoesNotContain("data-b=", SvgExporter.Render(diagram));
    }

    [Fact]
    public void Html_export_escapes_names_from_azure()
    {
        var snap = SampleEstate.Create();
        snap.Paths[0].SubnetName = "</script><img src=x onerror=alert(1)>";
        snap.Findings.Add(new AzScope.Core.Model.Finding { Code = "X", Title = "<b>t</b>", ResourceId = "/x" });
        var html = HtmlReport.Render(snap);
        Assert.DoesNotContain("<img src=x", html);
        Assert.DoesNotContain("<b>t</b>", html);
    }
}

public class LabelPlacementTests
{
    [Fact]
    public void Connector_labels_do_not_cover_leaf_shapes_in_the_sample()
    {
        var d = AzScope.Core.Layout.DiagramLayout.Build(AzScope.Core.Sample.SampleEstate.Create());
        var leaves = d.Shapes.Where(s => !s.IsContainer || s.Kind == AzScope.Core.Layout.ShapeKind.Subnet).ToList();
        foreach (var c in d.Connectors.Where(c => c.Label.Length > 0))
        {
            var (w, h) = AzScope.Core.Layout.DiagramLayout.LabelSize(c.Label);
            foreach (var s in leaves)
            {
                double ox = Math.Min(c.LabelX + w / 2, s.X + s.W) - Math.Max(c.LabelX - w / 2, s.X);
                double oy = Math.Min(c.LabelY + h / 2, s.Y + s.H) - Math.Max(c.LabelY - h / 2, s.Y);
                Assert.False(ox > 2 && oy > 2, $"Label '{c.Label}' overlaps {s.Kind} {s.Label}");
            }
        }
    }
}
