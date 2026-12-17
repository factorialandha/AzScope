using AzScope.Core.Model;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>Older snapshots can hold null text on a finding; searching and listing them must not throw.</summary>
public class OldSnapshotNullTests
{
    [Fact]
    public void A_finding_saved_with_null_text_reads_back_as_empty_text()
    {
        var snap = Snapshot.FromJson("""
            {"meta":{},"inventory":{},"findings":[{"code":null,"severity":"high","title":null,"detail":null,"resourceId":null}]}
            """);
        var f = Assert.Single(snap.Findings);
        Assert.Equal(("", "", "", ""), (f.Code, f.Title, f.Detail, f.ResourceId));
        // What the Findings search does on every row.
        Assert.DoesNotContain(new[] { f.Title, f.Detail, f.Code, f.ResourceId }, t => t.Contains("vm", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("", new Finding { Detail = null! }.Detail);
    }
}
