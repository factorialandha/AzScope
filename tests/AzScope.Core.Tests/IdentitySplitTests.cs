using System.Text.Json.Nodes;
using AzScope.Core.Access;
using AzScope.Core.Model;

namespace AzScope.Core.Tests;

/// <summary>Identity data lives in its own snapshot and file, never inside a network snapshot.</summary>
public class IdentitySplitTests
{
    private static AccessReport Report() => new()
    {
        CollectedBy = "alice@contoso.example",
        Source = "Signed in",
        Assignments = [new AccessAssignment { PrincipalId = "p1", RoleName = "Reader", Scope = "/subscriptions/s1" }],
    };

    [Fact]
    public void A_network_snapshot_never_writes_access()
    {
        var snap = new Snapshot { LegacyAccess = Report() };
        var json = JsonNode.Parse(snap.ToJson())!.AsObject();
        Assert.False(json.ContainsKey("access"));
        Assert.False(JsonNode.Parse(new Snapshot().ToJson())!.AsObject().ContainsKey("access"));
    }

    [Fact]
    public void An_older_combined_snapshot_splits_into_both_halves()
    {
        var old = JsonNode.Parse(new Snapshot().ToJson())!.AsObject();
        old["access"] = JsonNode.Parse(new IdentitySnapshot { Access = Report() }.ToJson())!["access"]!.DeepClone();
        var json = old.ToJsonString();

        var network = Snapshot.FromJson(json);
        var identity = network.TakeIdentity();
        Assert.NotNull(identity);
        Assert.Null(network.LegacyAccess);
        Assert.Single(identity!.Access.Assignments);
        Assert.Equal("identity", identity.Kind);

        // Opening the old file as identity gives its identity half.
        Assert.Single(IdentitySnapshot.FromJson(json).Access.Assignments);
    }

    [Fact]
    public void Each_kind_refuses_the_other()
    {
        var identityJson = new IdentitySnapshot { Access = Report() }.ToJson();
        Assert.True(IdentitySnapshot.IsIdentityJson(identityJson));
        Assert.Throws<InvalidDataException>(() => Snapshot.FromJson(identityJson));
        Assert.Throws<InvalidDataException>(() => IdentitySnapshot.FromJson(new Snapshot().ToJson()));
    }

    [Fact]
    public void A_newer_identity_schema_is_refused()
    {
        var id = new IdentitySnapshot();
        id.Meta.Schema = IdentitySnapshot.SchemaVersion + 1;
        Assert.Throws<InvalidDataException>(() => IdentitySnapshot.FromJson(id.ToJson()));
    }

    [Fact]
    public async Task Save_and_load_any_round_trip_both_kinds()
    {
        var dir = Directory.CreateTempSubdirectory("azscope-identity-").FullName;
        try
        {
            var idPath = Path.Combine(dir, "estate" + IdentitySnapshot.FileSuffix);
            await new IdentitySnapshot { Access = Report() }.SaveAsync(idPath);
            var (n1, i1) = await IdentitySnapshot.LoadAnyAsync(idPath);
            Assert.Null(n1);
            Assert.Single(i1!.Access.Assignments);

            var netPath = Path.Combine(dir, "estate.json");
            await File.WriteAllTextAsync(netPath, new Snapshot().ToJson());
            var (n2, i2) = await IdentitySnapshot.LoadAnyAsync(netPath);
            Assert.NotNull(n2);
            Assert.Null(i2);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void From_takes_meta_from_the_report_and_targets()
    {
        var targets = new[] { new AccessTarget("S1", "sub-1", "t1"), new AccessTarget("S2", "sub-2", "t1") };
        var id = IdentitySnapshot.From(Report(), targets, "S1");
        Assert.Equal(["s1", "s2"], id.Meta.Scope.SubscriptionIds);
        Assert.Equal(["t1"], id.Meta.TenantIds);
        Assert.Equal("s1", id.Meta.Scope.SingleSubscriptionId);
        Assert.Equal("alice@contoso.example", id.Meta.ScannedBy);
        Assert.Equal("Signed in", id.Meta.AuthMethod);
    }
}
