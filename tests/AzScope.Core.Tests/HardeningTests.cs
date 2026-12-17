using System.IO.Compression;
using System.Text;
using System.Xml.Linq;
using AzScope.Core.Access;
using AzScope.Core.Export;
using AzScope.Core.Offline;
using AzScope.Core.Sample;
using AzScope.Core.Updates;

namespace AzScope.Core.Tests;

/// <summary>Regression tests for the static-analysis and exploit-check pass (December 2026).</summary>
public class HardeningTests
{
    private static string Manifest(string calls) =>
        $$"""{"format":1,"tool":"AzScope offline collection","module":"network","user":"u","tenantId":"t","collectedAt":"2026-12-01T00:00:00Z","calls":{{calls}}}""";

    [Fact]
    public void A_collection_that_unpacks_past_the_limit_is_refused_not_read_into_memory()
    {
        var dir = Directory.CreateTempSubdirectory("bomb-").FullName;
        try
        {
            var zip = Path.Combine(dir, "bomb.zip");
            using (var z = ZipFile.Open(zip, ZipArchiveMode.Create))
            {
                using (var w = new StreamWriter(z.CreateEntry("manifest.json").Open()))
                    w.Write(Manifest("""[{"method":"GET","path":"/subscriptions?api-version=1","status":200,"file":"calls/1.json"}]"""));
                using var s = z.CreateEntry("calls/1.json", CompressionLevel.Fastest).Open();
                var chunk = new byte[1 << 20];
                Array.Fill(chunk, (byte)' ');
                for (long written = 0; written <= OfflineImport.MaxFileBytes; written += chunk.Length) s.Write(chunk);
            }
            Assert.True(new FileInfo(zip).Length < 4 * 1024 * 1024);
            var ex = Assert.Throws<InvalidDataException>(() => OfflineImport.Load(zip));
            Assert.Contains("larger than", ex.Message);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData("null")]
    [InlineData("""[{"method":"GET","path":"/x","status":200,"file":null}]""")]
    [InlineData("""[null]""")]
    public void A_damaged_manifest_gets_a_clear_error(string calls)
    {
        var dir = Directory.CreateTempSubdirectory("bad-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "manifest.json"), Manifest(calls));
            var ex = Assert.Throws<InvalidDataException>(() => OfflineImport.Load(dir));
            Assert.Contains("damaged", ex.Message);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData("\t=1+1")]
    [InlineData("\r=1+1")]
    [InlineData("=HYPERLINK(\"http://x\")")]
    public void Csv_cells_that_a_spreadsheet_would_run_are_neutralised(string value)
    {
        var csv = Csv.Table(["a"], [[value]]);
        var cell = csv.Split('\n', 2)[1].TrimStart('"');
        Assert.StartsWith("'", cell);
    }

    [Fact]
    public void Drawio_edge_labels_are_html_escaped_inside_the_xml()
    {
        var snap = SampleEstate.Create();
        foreach (var v in snap.Inventory.VirtualNetworks)
            foreach (var p in v.Peerings) p.PeeringState = "<img src=x onerror=alert(1)>";
        var xml = XDocument.Parse(DrawioExporter.Render(snap));
        var values = xml.Descendants("mxCell").Where(e => e.Attribute("edge")?.Value == "1").Select(e => e.Attribute("value")?.Value ?? "").ToList();
        Assert.Contains(values, v => v.Contains("&lt;img", StringComparison.Ordinal));
        // html=1: draw.io reads the decoded value as HTML, so no decoded value may hold markup.
        Assert.DoesNotContain(values, v => v.Contains("<img", StringComparison.Ordinal));
    }

    [Fact]
    public void A_release_tag_too_big_for_an_int_is_ignored_not_thrown()
    {
        Assert.Null(AppVersion.TryParse("99999999999.0.0"));
        Assert.Null(AppVersion.TryParse("0.2.0-preview.99999999999"));
        var json = """[{"tag_name":"99999999999.0.0","prerelease":false,"draft":false,"assets":[]},{"tag_name":"0.3.0","prerelease":false,"draft":false,"assets":[]}]""";
        Assert.Equal("0.3.0", UpdateChecker.Pick(json, AppVersion.TryParse("0.2.0")!, UpdateChannel.Stable)?.Tag);
    }

    [Theory]
    [InlineData("https://graph.microsoft.com/v1.0/groups/00000000-0000-0000-0000-000000000001/transitiveMembers?$select=id", true)]
    [InlineData("https://graph.microsoft.com/v1.0/servicePrincipals/00000000-0000-0000-0000-000000000001/appRoleAssignedTo", true)]
    [InlineData("https://graph.microsoft.com/v1.0/servicePrincipals/00000000-0000-0000-0000-000000000001/owners", true)]
    [InlineData("https://graph.microsoft.com/v1.0/users/x/messages", false)]
    [InlineData("https://graph.microsoft.com/v1.0/users/x/mailFolders", false)]
    [InlineData("https://graph.microsoft.com/v1.0/users/x/drive", false)]
    [InlineData("https://graph.microsoft.com/v1.0/groups/x/drive", false)]
    [InlineData("https://graph.microsoft.com/v1.0/users/x/calendar", false)]
    public void Graph_guard_allows_directory_relationships_only(string url, bool allowed) =>
        Assert.Equal(allowed, GraphReadOnlyGuard.IsAllowed(HttpMethod.Get, new Uri(url)));
}
