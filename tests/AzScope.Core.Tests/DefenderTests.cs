using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G20: Defender for Cloud's open recommendations next to the exposure they concern.</summary>
public class DefenderTests
{
    private static readonly string JumpVm = $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg-app-prod/providers/Microsoft.Compute/virtualMachines/vm-jump-01";

    [Fact]
    public void Recommendations_on_the_vm_behind_a_public_ip_show_on_its_path()
    {
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.DefenderRead = true;
        snap.Inventory.DefenderRecommendations.AddRange([
            new() { ResourceId = JumpVm, Name = "Management ports should be closed on your virtual machines", Severity = "High" },
            new() { ResourceId = JumpVm.ToUpperInvariant(), Name = "Machines should have vulnerability findings resolved", Severity = "Low" },
            new() { ResourceId = $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/elsewhere", Name = "x", Severity = "High" },
        ]);
        var entries = new ExposureAnalyzer(new NetworkIndex(snap.Inventory)).Run();
        var jump = entries.Single(e => e.PublicIp == "20.68.14.7");
        Assert.Equal(2, jump.Defender.Count);
        Assert.Equal("2 open: Management ports should be closed on your virtual machines (High); Machines should have vulnerability findings resolved (Low)", jump.DefenderText);
        Assert.All(entries.Where(e => e != jump), e => Assert.Empty(e.Defender));
        Analyzer.Analyze(snap);
        Assert.Contains("Management ports should be closed", Csv.Exposure(snap));
    }

    [Fact]
    public void Only_unhealthy_assessments_on_azure_resources_are_kept()
    {
        using var doc = JsonDocument.Parse("""
        {"value":[
          {"properties":{"displayName":"Open","status":{"code":"Unhealthy"},"resourceDetails":{"Source":"Azure","Id":"/subscriptions/s/r/1"},"metadata":{"severity":"Medium"}}},
          {"properties":{"displayName":"Fine","status":{"code":"Healthy"},"resourceDetails":{"Source":"Azure","Id":"/subscriptions/s/r/2"}}},
          {"properties":{"displayName":"N/A","status":{"code":"NotApplicable"},"resourceDetails":{"Source":"Azure","Id":"/subscriptions/s/r/3"}}},
          {"properties":{"displayName":"On-prem SQL","status":{"code":"Unhealthy"},"resourceDetails":{"Source":"OnPremiseSql","machineName":"m"}}}
        ]}
        """);
        var recs = Mappers.DefenderRecommendations(doc.RootElement.GetProperty("value").EnumerateArray());
        var r = Assert.Single(recs);
        Assert.Equal(("/subscriptions/s/r/1", "Open", "Medium"), (r.ResourceId, r.Name, r.Severity));
        Assert.EndsWith("/providers/Microsoft.Security/assessments?api-version=2021-06-01&$expand=metadata", DiscoveryService.DefenderAssessmentsPath("s"));
    }

    [Fact]
    public void An_assessment_with_no_resource_id_in_its_details_is_matched_by_its_own_id()
    {
        using var doc = JsonDocument.Parse("""
        {"value":[{"id":"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1/providers/Microsoft.Security/assessments/abc",
          "properties":{"displayName":"Open","status":{"code":"Unhealthy"},"resourceDetails":{"Source":"Azure"},"metadata":{"severity":"High"}}}]}
        """);
        var r = Assert.Single(Mappers.DefenderRecommendations(doc.RootElement.GetProperty("value").EnumerateArray()));
        Assert.Equal("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1", r.ResourceId);
    }

    [Fact]
    public void Resource_graph_rows_map_to_the_same_recommendations()
    {
        using var doc = JsonDocument.Parse("""
        [{"id":"/subscriptions/s/r/1/providers/Microsoft.Security/assessments/a","subscriptionId":"s","resourceId":"/subscriptions/s/r/1","displayName":"Open","severity":"Medium"},
         {"id":"/subscriptions/s/r/2/providers/Microsoft.Security/assessments/b","subscriptionId":"s","resourceId":"","displayName":"From the id","severity":"Low"},
         {"id":"/weird","subscriptionId":"s","resourceId":"","displayName":"Nothing to match","severity":"Low"}]
        """);
        var recs = Mappers.DefenderRecommendationsFromGraph(doc.RootElement.EnumerateArray());
        Assert.Equal([("/subscriptions/s/r/1", "Open", "Medium"), ("/subscriptions/s/r/2", "From the id", "Low")],
            recs.Select(r => (r.ResourceId, r.Name, r.Severity)));
        // The query keeps only unhealthy assessments on Azure resources, and only the columns the scan reads.
        Assert.StartsWith("securityresources", DiscoveryService.DefenderGraphQuery);
        Assert.Contains("=~ 'Unhealthy'", DiscoveryService.DefenderGraphQuery);
        Assert.DoesNotContain("remediation", DiscoveryService.DefenderGraphQuery, StringComparison.OrdinalIgnoreCase);
    }
}
