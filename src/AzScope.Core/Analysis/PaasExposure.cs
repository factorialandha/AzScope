using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>How far a PaaS resource's public endpoint is open.</summary>
public enum PaasAccess
{
    /// <summary>Public network access is off, or the resource lives in a delegated subnet: nothing reaches it from the internet.</summary>
    Private,
    /// <summary>The public endpoint is on but its firewall denies by default and lists no public addresses: only VNet rules or trusted Azure services.</summary>
    ServiceOnly,
    /// <summary>Only the listed public addresses get in.</summary>
    Restricted,
    /// <summary>A 0.0.0.0 rule lets in any Azure resource, in any tenant, and no other public address.</summary>
    AzureServices,
    /// <summary>Every internet address gets in (no firewall, default action Allow, or a rule for all addresses).</summary>
    Open,
    /// <summary>The public endpoint is on, but its firewall rules couldn't be read.</summary>
    NotChecked,
}

/// <summary>
/// Works out whether a PaaS resource's own public endpoint can be reached from the internet, from the network settings a
/// scan read (public network access, the service firewall and private endpoints). Snapshot only: it never calls Azure.
/// </summary>
public static class PaasExposure
{
    public static string ServiceName(string type) => type switch
    {
        "microsoft.storage/storageaccounts" => "Storage account",
        "microsoft.keyvault/vaults" => "Key Vault",
        "microsoft.sql/servers" => "SQL server",
        "microsoft.dbforpostgresql/flexibleservers" => "PostgreSQL flexible server",
        "microsoft.dbformysql/flexibleservers" => "MySQL flexible server",
        "microsoft.documentdb/databaseaccounts" => "Cosmos DB account",
        "microsoft.containerregistry/registries" => "Container registry",
        "microsoft.servicebus/namespaces" => "Service Bus namespace",
        "microsoft.eventhub/namespaces" => "Event Hubs namespace",
        "microsoft.cognitiveservices/accounts" => "Azure AI services account",
        "microsoft.search/searchservices" => "AI Search service",
        _ => type,
    };

    /// <summary>The port clients use on the public endpoint.</summary>
    public static string Ports(string type) => type switch
    {
        "microsoft.sql/servers" => "1433",
        "microsoft.dbforpostgresql/flexibleservers" => "5432",
        "microsoft.dbformysql/flexibleservers" => "3306",
        "microsoft.servicebus/namespaces" or "microsoft.eventhub/namespaces" => "443, 5671-5672",
        _ => "443",
    };

    public static PaasAccess Evaluate(PaasService s)
    {
        if (s.VnetInjected || s.PublicNetworkAccess.Equals("Disabled", StringComparison.OrdinalIgnoreCase)
            || s.PublicNetworkAccess.Equals("SecuredByPerimeter", StringComparison.OrdinalIgnoreCase))
            return PaasAccess.Private;
        if (s.RulesRead == false) return PaasAccess.NotChecked;
        if (s.DefaultAction.Equals("Allow", StringComparison.OrdinalIgnoreCase) || s.IpRules.Any(CoversEverything)) return PaasAccess.Open;
        if (s.IpRules.Count > 0) return PaasAccess.Restricted;
        return s.AllowsAzureServices ? PaasAccess.AzureServices : PaasAccess.ServiceOnly;
    }

    /// <summary>True for a rule that admits every IPv4 address: 0.0.0.0/0 or 0.0.0.0-255.255.255.255.</summary>
    public static bool CoversEverything(string rule) => rule.Trim() is "0.0.0.0/0" or "0.0.0.0-255.255.255.255" or "*" or "Any";

    /// <summary>A rule for a block of 16.7 million addresses or more (/8 or wider), which is close to open.</summary>
    public static bool IsBroad(string rule)
    {
        var r = rule.Trim();
        if (r.Contains('-'))
        {
            var parts = r.Split('-');
            return System.Net.IPAddress.TryParse(parts[0], out var a) && System.Net.IPAddress.TryParse(parts[1], out var b)
                && a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && b.AddressFamily == a.AddressFamily
                && (long)ToUInt(b) - ToUInt(a) >= (1L << 24) - 1;
        }
        var slash = r.IndexOf('/');
        return slash > 0 && int.TryParse(r[(slash + 1)..], out var len) && len <= 8 && !r.Contains(':');
    }

    private static uint ToUInt(System.Net.IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    /// <summary>The exposure rows: one per PaaS resource whose public endpoint any internet address, or a listed one, can reach.</summary>
    public static IEnumerable<ExposureEntry> Entries(Inventory inv, Func<string, string> subscriptionName)
    {
        foreach (var s in inv.PaasServices)
        {
            var access = Evaluate(s);
            if (access is PaasAccess.Private or PaasAccess.ServiceOnly) continue;
            var service = ServiceName(s.Type);
            bool anonymousBlobs = s.AllowBlobPublicAccess == true;
            bool explicitAll = s.IpRules.Any(CoversEverything);
            var pe = s.PrivateEndpointCount > 0
                ? $" It also has {s.PrivateEndpointCount} private endpoint{(s.PrivateEndpointCount == 1 ? "" : "s")}, so the public endpoint is probably not needed: turn public network access off."
                : "";
            var e = new ExposureEntry
            {
                Kind = ExposureKind.PaasPublic, Entry = s.Name, Target = $"{service} · {subscriptionName(s.SubscriptionId)}", Ports = Ports(s.Type),
                NsgRule = "n/a (service firewall)", EntryResourceId = s.Id, TargetResourceId = s.Id,
                Evidence = access == PaasAccess.NotChecked ? Evidence.Inferred : Evidence.Confirmed,
            };
            switch (access)
            {
                case PaasAccess.Open:
                    e.InFront = "None";
                    e.Unfiltered = true;
                    e.Risk = explicitAll || (anonymousBlobs && s.Type == "microsoft.storage/storageaccounts") ? ExposureRisk.High : ExposureRisk.Medium;
                    e.Why = (explicitAll
                        ? $"A firewall rule on the {service} allows every internet address."
                        : $"Public network access is on for all networks, so any internet address can reach the {service}'s endpoint. Only its sign-in or keys protect it.")
                        + (anonymousBlobs ? " Blob public access is allowed, so a container set to public can be read anonymously." : "") + pe;
                    break;
                case PaasAccess.AzureServices:
                    e.InFront = "Service firewall: Azure services only";
                    e.Risk = ExposureRisk.Medium;
                    e.Why = $"The {service} allows access from Azure services and resources. That means any Azure resource in any tenant, including other customers', not just yours." + pe;
                    break;
                case PaasAccess.Restricted:
                    bool broad = s.IpRules.Any(IsBroad);
                    e.InFront = $"Service firewall: {s.IpRules.Count} IP rule{(s.IpRules.Count == 1 ? "" : "s")}" + (s.AllowsAzureServices ? " + Azure services" : "");
                    e.PublicIp = string.Join(", ", s.IpRules.Take(3)) + (s.IpRules.Count > 3 ? ", …" : "");
                    e.Risk = broad || s.AllowsAzureServices ? ExposureRisk.Medium : ExposureRisk.Low;
                    e.Why = $"Only these public addresses reach the {service}: {string.Join(", ", s.IpRules.Take(5))}{(s.IpRules.Count > 5 ? ", …" : "")}."
                        + (broad ? " At least one rule covers a /8 or wider, which is close to open." : "")
                        + (s.AllowsAzureServices ? " It also allows any Azure resource, in any tenant." : "") + pe;
                    break;
                default:   // NotChecked
                    e.InFront = "Not checked";
                    e.Risk = ExposureRisk.Medium;
                    e.Why = $"Public network access is on for the {service}, but its firewall rules couldn't be read, so it may be open to the internet. Check its Networking page." + pe;
                    break;
            }
            e.Hops.Add(new(access == PaasAccess.Restricted ? $"Internet, from {e.PublicIp}" : access == PaasAccess.AzureServices ? "Any Azure resource, any tenant" : "Internet, any source",
                $"TCP {e.Ports}", "", HopVerdict.Source, Evidence.Inferred));
            // No resource id on the hop: PaaS resources aren't on the diagram, so the hop offers no "Show on diagram".
            e.Hops.Add(new($"{service} {s.Name}", e.InFront == "None" ? "Public endpoint, all networks" : e.InFront, "", HopVerdict.Reached, e.Evidence, null));
            yield return e;
        }
    }

    /// <summary>Findings for exposed PaaS endpoints only, per the exposure focus: open to all networks, or to any Azure tenant.</summary>
    public static IEnumerable<Finding> Findings(Inventory inv)
    {
        foreach (var s in inv.PaasServices)
        {
            var service = ServiceName(s.Type);
            var pe = s.PrivateEndpointCount > 0 ? " It has a private endpoint too, so public access can probably be turned off." : "";
            switch (Evaluate(s))
            {
                case PaasAccess.Open:
                    bool high = s.IpRules.Any(CoversEverything) || s.AllowBlobPublicAccess == true;
                    yield return new Finding
                    {
                        Code = "PAAS-PUBLIC-OPEN", Severity = high ? Severity.High : Severity.Medium, ResourceId = s.Id,
                        Title = $"{service} {s.Name} is reachable from any internet address",
                        Detail = (s.IpRules.Any(CoversEverything) ? "A firewall rule allows 0.0.0.0 to 255.255.255.255. " : "Public network access is on for all networks. ")
                            + (s.AllowBlobPublicAccess == true ? "Blob public access is allowed too, so public containers can be read without signing in. " : "")
                            + "Turn public network access off and use a private endpoint, or limit it to known addresses." + pe,
                    };
                    break;
                case PaasAccess.AzureServices:
                    yield return new Finding
                    {
                        Code = "PAAS-AZURE-SERVICES", Severity = Severity.Medium, ResourceId = s.Id,
                        Title = $"{service} {s.Name} accepts any Azure resource, in any tenant",
                        Detail = "Its firewall has the \"Allow Azure services and resources\" rule (0.0.0.0), which admits traffic from every Azure customer's resources, not only yours. Use a private endpoint or VNet rules instead." + pe,
                    };
                    break;
            }
        }
    }
}
