using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>F5 Orphans and waste against the sample estate. Reads the snapshot only and never deletes.</summary>
public class OrphanTests
{
    private static readonly string Rg = $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg-app-prod/providers/Microsoft.Network";

    private static List<Orphan> Run(Action<Inventory>? change = null)
    {
        var snap = SampleEstate.Create(analyze: false);
        change?.Invoke(snap.Inventory);
        return new OrphanFinder(new NetworkIndex(snap.Inventory)).Run();
    }

    [Fact]
    public void The_sample_estate_has_no_orphans()
    {
        Assert.Empty(Run());
        Assert.Equal("No unused network resources in this snapshot", OrphanFinder.Summary([]));
    }

    [Fact]
    public void Unused_resources_are_found_and_the_costly_ones_come_first()
    {
        var list = Run(inv =>
        {
            inv.PublicIps.Add(new() { Id = $"{Rg}/publicIPAddresses/pip-old", Name = "pip-old", Sku = "Standard", IpAddress = "20.1.2.3" });
            inv.PublicIps.Add(new() { Id = $"{Rg}/publicIPAddresses/pip-dyn", Name = "pip-dyn", Sku = "Basic" });
            inv.NetworkSecurityGroups.Add(new() { Id = $"{Rg}/networkSecurityGroups/nsg-old", Name = "nsg-old", Rules = [new() { Name = "allow-x", Direction = "Inbound", Access = "Allow" }] });
            inv.RouteTables.Add(new() { Id = $"{Rg}/routeTables/rt-old", Name = "rt-old" });
            inv.NatGateways.Add(new() { Id = $"{Rg}/natGateways/ng-old", Name = "ng-old", PublicIpIds = [$"{Rg}/publicIPAddresses/pip-ng-old"] });
            inv.PublicIps.Add(new() { Id = $"{Rg}/publicIPAddresses/pip-ng-old", Name = "pip-ng-old", Sku = "Standard", IpAddress = "20.1.2.4" });
        });
        Assert.Equal(["ng-old", "pip-old", "pip-dyn", "nsg-old", "rt-old"], list.Select(o => o.Name));
        Assert.Equal(36.50m, list[0].MonthlyUsd);   // NAT gateway plus its public IP
        Assert.Contains("billed while it is unused", list[1].Why);
        Assert.Equal(0, list[2].MonthlyUsd);
        Assert.Contains("retired", list[2].Why);
        Assert.Contains("1 custom rule", list[3].Why);
        Assert.All(list, o => Assert.Equal("sub-app-prod", o.SubscriptionName));
        Assert.Equal("5 unused resources · about $40 a month at list price", OrphanFinder.Summary(list));
    }

    [Fact]
    public void A_gateway_with_no_connections_is_flagged_with_the_point_to_site_caveat()
    {
        var list = Run(inv => inv.Connections.RemoveAll(c => c.GatewayId == SampleEstate.VpnGateway));
        var gw = Assert.Single(list);
        Assert.Equal(OrphanKind.GatewayWithoutConnections, gw.Kind);
        Assert.Equal("vpngw-hub", gw.Name);
        Assert.Contains("Point-to-site clients aren't read", gw.Why);
        Assert.True(gw.MonthlyUsd > 0);
    }

    [Fact]
    public void An_empty_subnet_is_flagged_only_when_azure_reported_its_ip_configurations()
    {
        Subnet Batch(Inventory inv) => inv.VirtualNetworks.Single(v => v.Id == SampleEstate.DataVnet).Subnets.Single(s => s.Name == "snet-batch");
        Assert.Empty(Run(inv => Batch(inv).IpConfigurationCount = null));   // an older snapshot: unknown, not empty
        Assert.Empty(Run(inv => Batch(inv).IpConfigurationCount = 3));      // VM scale set NICs live here
        var e = Assert.Single(Run(inv => Batch(inv).IpConfigurationCount = 0));
        Assert.Equal(OrphanKind.EmptySubnet, e.Kind);
        Assert.Equal("vnet-data-prod/snet-batch", e.Name);
        Assert.Empty(Run(inv => { Batch(inv).IpConfigurationCount = 0; Batch(inv).Delegations = ["Microsoft.Web/serverFarms"]; }));
        Assert.Empty(Run(inv => { Batch(inv).IpConfigurationCount = 0; Batch(inv).PrivateEndpointCount = 1; }));
    }

    [Fact]
    public void A_delegated_app_service_subnet_with_no_ip_configurations_is_not_flagged()
    {
        var s = Mappers.Subnet(JsonDocument.Parse("""
            {"id":"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v/subnets/snet-appsvc","name":"snet-appsvc",
             "properties":{"addressPrefix":"10.20.9.0/26",
               "delegations":[{"name":"d","properties":{"serviceName":"Microsoft.Web/serverFarms"}}],
               "serviceAssociationLinks":[{"id":"sal","properties":{"linkedResourceType":"Microsoft.Web/serverfarms"}}]}}
            """).RootElement);
        Assert.Equal(0, s.IpConfigurationCount);
        Assert.Equal(1, s.ServiceLinkCount);
        Assert.Empty(Run(inv => inv.VirtualNetworks.Single(v => v.Id == SampleEstate.DataVnet).Subnets.Add(s)));
        // The same subnet held only by a service link (no delegation listed) is still in use.
        s.Delegations.Clear();
        Assert.Empty(Run(inv => inv.VirtualNetworks.Single(v => v.Id == SampleEstate.DataVnet).Subnets.Add(s)));
    }

    [Fact]
    public void Reserved_subnet_names_are_never_flagged()
    {
        Assert.Empty(Run(inv => inv.VirtualNetworks.Single(v => v.Id == SampleEstate.HubVnet).Subnets.ForEach(s => s.IpConfigurationCount = 0)));
    }

    [Fact]
    public void Subnet_ip_configurations_are_counted_and_missing_arrays_mean_none()
    {
        var s = Mappers.Subnet(JsonDocument.Parse("""{"id":"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v/subnets/a","name":"a","properties":{"addressPrefix":"10.0.0.0/24","ipConfigurations":[{"id":"n1"},{"id":"n2"}],"applicationGatewayIPConfigurations":[{"id":"g"}]}}""").RootElement);
        Assert.Equal(3, s.IpConfigurationCount);
        var empty = Mappers.Subnet(JsonDocument.Parse("""{"id":"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v/subnets/b","name":"b","properties":{"addressPrefix":"10.0.1.0/24"}}""").RootElement);
        Assert.Equal(0, empty.IpConfigurationCount);
        var unreported = Mappers.Subnet(JsonDocument.Parse("""{"id":"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v/subnets/c","name":"c"}""").RootElement);
        Assert.Null(unreported.IpConfigurationCount);
    }

    [Fact]
    public void Out_of_scope_resources_are_left_out_and_the_csv_has_a_row_each()
    {
        var other = "/subscriptions/99999999-9999-4999-8999-999999999999/resourceGroups/r/providers/Microsoft.Network";
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.RouteTables.Add(new() { Id = $"{other}/routeTables/rt-elsewhere", Name = "rt-elsewhere" });
        snap.Inventory.RouteTables.Add(new() { Id = $"{Rg}/routeTables/rt-old", Name = "rt-old" });
        Assert.Equal(["rt-old"], new OrphanFinder(new NetworkIndex(snap.Inventory)).Run().Select(o => o.Name));
        var csv = Csv.Orphans(snap);
        Assert.Contains("RouteTable,rt-old,sub-app-prod,0.00", csv);
        Assert.Contains("orphans.csv", Csv.All(snap).Select(x => x.Name));
    }
}
