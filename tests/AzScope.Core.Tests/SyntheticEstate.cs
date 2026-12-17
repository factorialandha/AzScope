using AzScope.Core.Model;

namespace AzScope.Core.Tests;

/// <summary>A large made-up estate for performance checks (P1-7): one hub subscription and many spoke subscriptions.</summary>
public static class SyntheticEstate
{
    public static Snapshot Create(int subscriptions = 50, int vnetsPerSubscription = 10, int subnetsPerVnet = 6, int nicsPerSubnet = 4)
    {
        var snap = new Snapshot();
        var inv = snap.Inventory;
        string Sub(int i) => $"{i:00000000}-0000-4000-8000-000000000000";
        string Rg(int s) => $"/subscriptions/{Sub(s)}/resourceGroups/rg-net";
        string Id(int s, string type, string name) => $"{Rg(s)}/providers/Microsoft.Network/{type}/{name}";

        // Hub: firewall, ExpressRoute and VPN gateways, one route table per spoke subscription.
        inv.Subscriptions.Add(new SubscriptionInfo { Id = Sub(0), Name = "sub-hub", TenantId = "t", Coverage = Coverage.ReadOnly });
        var hub = new VirtualNetwork { Id = Id(0, "virtualNetworks", "vnet-hub"), Name = "vnet-hub", AddressPrefixes = ["10.0.0.0/16"] };
        hub.Subnets.Add(new Subnet { Id = $"{hub.Id}/subnets/AzureFirewallSubnet", Name = "AzureFirewallSubnet", AddressPrefixes = ["10.0.1.0/26"] });
        hub.Subnets.Add(new Subnet { Id = $"{hub.Id}/subnets/GatewaySubnet", Name = "GatewaySubnet", AddressPrefixes = ["10.0.2.0/27"] });
        inv.VirtualNetworks.Add(hub);
        inv.Firewalls.Add(new AzureFirewall { Id = Id(0, "azureFirewalls", "afw-hub"), Name = "afw-hub", SubnetId = hub.Subnets[0].Id, PrivateIpAddress = "10.0.1.4", SkuTier = "Premium" });
        inv.Gateways.Add(new VirtualNetworkGateway { Id = Id(0, "virtualNetworkGateways", "ergw"), Name = "ergw", SubnetId = hub.Subnets[1].Id, GatewayType = "ExpressRoute", Sku = "ErGw2AZ" });
        inv.LocalGateways.Add(new LocalNetworkGateway { Id = Id(0, "localNetworkGateways", "lng-dc"), Name = "lng-dc", AddressPrefixes = ["192.168.0.0/16"] });

        int spoke = 0;
        for (int s = 1; s < subscriptions; s++)
        {
            inv.Subscriptions.Add(new SubscriptionInfo { Id = Sub(s), Name = $"sub-spoke-{s:000}", TenantId = "t", Coverage = Coverage.ReadOnly });
            var rt = new RouteTable { Id = Id(s, "routeTables", "rt-spoke"), Name = "rt-spoke" };
            rt.Routes.Add(new RouteEntry { Name = "default-via-fw", AddressPrefix = "0.0.0.0/0", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" });
            inv.RouteTables.Add(rt);
            var nsg = new NetworkSecurityGroup { Id = Id(s, "networkSecurityGroups", "nsg-spoke"), Name = "nsg-spoke" };
            nsg.Rules.Add(new SecurityRule { Name = "allow-https", Priority = 100, Direction = "Inbound", Access = "Allow", Protocol = "Tcp",
                SourceAddressPrefixes = ["10.0.0.0/8"], SourcePortRanges = ["*"], DestinationAddressPrefixes = ["*"], DestinationPortRanges = ["443"] });
            inv.NetworkSecurityGroups.Add(nsg);
            for (int v = 0; v < vnetsPerSubscription; v++, spoke++)
            {
                // 10.(1 + spoke / 256).(spoke % 256).0/24 per VNet would be too small; use /20 slices of 10.16.0.0/12 and up.
                int a = 16 + spoke / 16, b = (spoke % 16) * 16;
                var vnet = new VirtualNetwork { Id = Id(s, "virtualNetworks", $"vnet-{s:000}-{v:00}"), Name = $"vnet-{s:000}-{v:00}", AddressPrefixes = [$"10.{a}.{b}.0/20"] };
                for (int n = 0; n < subnetsPerVnet; n++)
                {
                    var sn = new Subnet { Id = $"{vnet.Id}/subnets/snet-{n}", Name = $"snet-{n}", AddressPrefixes = [$"10.{a}.{b + n / 2}.{(n % 2) * 128}/25"],
                        RouteTableId = rt.Id, NetworkSecurityGroupId = nsg.Id };
                    vnet.Subnets.Add(sn);
                    for (int k = 0; k < nicsPerSubnet; k++)
                        inv.NetworkInterfaces.Add(new NetworkInterface { Id = Id(s, "networkInterfaces", $"nic-{s}-{v}-{n}-{k}"), Name = $"nic-{s}-{v}-{n}-{k}",
                            SubnetId = sn.Id, PrivateIpAddress = $"10.{a}.{b + n / 2}.{(n % 2) * 128 + 4 + k}" });
                }
                vnet.Peerings.Add(new VnetPeering { Id = $"{vnet.Id}/virtualNetworkPeerings/to-hub", Name = "to-hub", RemoteVnetId = hub.Id, PeeringState = "Connected",
                    UseRemoteGateways = true, AllowForwardedTraffic = true, RemoteAddressPrefixes = hub.AddressPrefixes });
                hub.Peerings.Add(new VnetPeering { Id = $"{hub.Id}/virtualNetworkPeerings/to-{vnet.Name}", Name = $"to-{vnet.Name}", RemoteVnetId = vnet.Id, PeeringState = "Connected",
                    AllowGatewayTransit = true, AllowForwardedTraffic = true, RemoteAddressPrefixes = vnet.AddressPrefixes });
                inv.VirtualNetworks.Add(vnet);
            }
        }
        snap.Meta.Scope.SubscriptionIds = inv.Subscriptions.Select(x => x.Id).ToList();
        return snap;
    }
}
