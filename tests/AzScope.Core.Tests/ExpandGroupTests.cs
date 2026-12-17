using AzScope.Core.Analysis;
using AzScope.Core.Layout;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class ExpandGroupTests
{
    private static Model.Snapshot WithExtraNics(int count)
    {
        var snap = SampleEstate.Create(analyze: false);
        var web = $"{SampleEstate.AppVnet}/subnets/snet-web";
        for (int i = 0; i < count; i++)
            snap.Inventory.NetworkInterfaces.Add(new() { Id = $"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/nic-in-{i:00}", Name = $"nic-in-{i:00}", SubnetId = web });
        Analyzer.Analyze(snap);
        return snap;
    }

    [Fact]
    public void A_group_opens_to_every_member_and_offers_to_fold_again()
    {
        var snap = WithExtraNics(9);
        var closed = DiagramLayout.Build(snap);
        var group = Assert.Single(closed.Shapes, s => s.Id.StartsWith("node:workloads:"));
        Assert.True(DiagramLayout.IsGroupId(group.Id));
        Assert.EndsWith("more resources", group.Label);
        Assert.Contains("nic-in-08", group.Data["Members"]);
        Assert.DoesNotContain(closed.Shapes, s => s.Label == "nic-in-08");

        var open = DiagramLayout.Build(snap, new LayoutOptions { ExpandedGroups = [group.Id] });
        Assert.Contains(open.Shapes, s => s.Label == "nic-in-08");
        var fold = Assert.Single(open.Shapes, s => s.Id == group.Id);   // same id, so a second click folds it
        Assert.Equal("Show fewer", fold.Label);

        // The subnet grows to hold them all.
        var subnet = open.Find(fold.ParentId!)!;
        Assert.True(subnet.H > closed.Find(group.ParentId!)!.H);
        Assert.All(open.Shapes.Where(s => s.ParentId == subnet.Id), s => Assert.True(s.Y + s.H <= subnet.Y + subnet.H));
    }

    [Fact]
    public void Default_layout_is_unchanged_without_expanded_groups()
    {
        var snap = WithExtraNics(9);
        var a = DiagramLayout.Build(snap);
        var b = DiagramLayout.Build(snap, new LayoutOptions { ExpandedGroups = [] });
        Assert.Equal(a.Shapes.Select(s => (s.Id, s.X, s.Y, s.H)), b.Shapes.Select(s => (s.Id, s.X, s.Y, s.H)));
    }
}
