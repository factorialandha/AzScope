using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AzScope.Core.Analysis;
using AzScope.Core.Model;

namespace AzScope.Core.Export;

/// <summary>
/// Makes a copy of a snapshot that is safe to share outside the team: subscription, tenant, resource group and
/// resource names become stable pseudonyms (vnet-01, nsg-03), and IP addresses are remapped with a prefix-preserving
/// keyed scheme, so containment, overlaps and routing decisions come out the same. The analysis is then re-run on the
/// copy, so no text from the original findings survives. The original snapshot is never changed.
/// </summary>
/// <remarks>
/// What is kept on purpose: Azure locations, SKUs, service tags, ports and protocols, the reserved subnet names
/// (GatewaySubnet, AzureFirewallSubnet and the like), default NSG rule names and Azure's own privatelink zone names, because
/// the analysis depends on them and they say nothing about the owner. The private ranges keep their heads
/// (10/8, 172.16/12, 192.168/16, 100.64/10) and other addresses keep their first octet.
/// </remarks>
public sealed class SnapshotRedactor
{
    private readonly byte[] _key;
    private readonly Dictionary<string, string> _guids = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _rgs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _resources = new(StringComparer.OrdinalIgnoreCase);   // "type/name" → pseudonym
    private readonly Dictionary<string, string> _names = new(StringComparer.OrdinalIgnoreCase);       // bare name → pseudonym
    private readonly Dictionary<string, string> _fqdns = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _counters = new(StringComparer.OrdinalIgnoreCase);
    private Regex? _nameRegex;
    private Regex? _shortNameRegex;

    private static readonly HashSet<string> KeptNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "GatewaySubnet", "AzureFirewallSubnet", "AzureFirewallManagementSubnet", "AzureBastionSubnet", "RouteServerSubnet",
        "AllowVnetInBound", "AllowAzureLoadBalancerInBound", "DenyAllInBound", "AllowVnetOutBound", "AllowInternetOutBound", "DenyAllOutBound",
        "default",
    };

    /// <summary>Values under these keys are enum-like or functional and are never rewritten.</summary>
    private static readonly HashSet<string> KeptKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "location", "sku", "skuTier", "type", "kind", "protocol", "protocols", "access", "direction", "nextHopType", "source", "state",
        "gatewayType", "vpnType", "connectionType", "connectionStatus", "peeringState", "peeringSyncLevel", "origin", "ruleType", "action",
        "threatIntelMode", "wafMode", "fqdnTags", "delegations", "serviceEndpoints", "privateEndpointNetworkPolicies", "coverage",
        "authMethod", "tool", "toolVersion", "apiVersions", "serviceProvider", "peeringLocation", "circuitProvisioningState",
        "serviceProviderProvisioningState", "peerings", "sourcePortRanges", "destinationPortRanges", "destinationPorts", "translatedPort",
        "publicNetworkAccess", "defaultAction", "mode", "outboundType", "virtualNetworkType", "ddosProtectionMode", "intrusionDetectionMode",
        "imagePublisher", "imageOffer", "imageSku", "planPublisher", "planProduct",
    };

    private static readonly HashSet<string> FqdnKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "destinationFqdns", "targetFqdns", "translatedFqdn", "fqdn", "hostNames", "endpointHostNames", "originHostNames", "domain",
        "hostName",
    };

    private static readonly Dictionary<string, string> Prefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["virtualNetworks"] = "vnet", ["subnets"] = "snet", ["networkSecurityGroups"] = "nsg", ["routeTables"] = "rt",
        ["azureFirewalls"] = "afw", ["firewallPolicies"] = "fwp", ["ipGroups"] = "ipg", ["virtualNetworkGateways"] = "gw",
        ["localNetworkGateways"] = "lng", ["connections"] = "conn", ["expressRouteCircuits"] = "erc", ["natGateways"] = "ng",
        ["publicIPAddresses"] = "pip", ["networkInterfaces"] = "nic", ["loadBalancers"] = "lb", ["applicationGateways"] = "agw",
        ["virtualHubs"] = "vhub", ["virtualWans"] = "vwan", ["privateDnsZones"] = "zone", ["virtualMachines"] = "vm",
        ["virtualNetworkPeerings"] = "peer", ["ruleCollectionGroups"] = "rcg", ["ipConfigurations"] = "ipconfig",
        ["bastionHosts"] = "bas", ["privateEndpoints"] = "pe", ["virtualMachineScaleSets"] = "vmss", ["frontendIPConfigurations"] = "fe",
        ["backendAddressPools"] = "pool", ["securityRules"] = "rule", ["routes"] = "route",
        ["storageAccounts"] = "st", ["vaults"] = "kv", ["servers"] = "sql", ["flexibleServers"] = "db", ["databaseAccounts"] = "cosmos",
        ["registries"] = "acr", ["namespaces"] = "ns", ["accounts"] = "ai", ["searchServices"] = "srch",
        ["sites"] = "app", ["containerApps"] = "ca", ["managedEnvironments"] = "cae", ["managedClusters"] = "aks", ["service"] = "apim",
        ["profiles"] = "afd", ["frontDoors"] = "fd", ["frontDoorWebApplicationFirewallPolicies"] = "waf",
        ["slots"] = "slot", ["afdEndpoints"] = "ep", ["customDomains"] = "cd", ["frontendEndpoints"] = "fep", ["routingRules"] = "rr",
        ["managementGroups"] = "mg", ["applicationSecurityGroups"] = "asg", ["ApplicationGatewayWebApplicationFirewallPolicies"] = "waf",
    };

    /// <summary>Ids at or under a management group (policy assignments and definitions there), which carry its name.</summary>
    private const string MgIdPrefix = "/providers/Microsoft.Management/managementGroups/";

    private static bool IsId(string s) =>
        s.StartsWith("/subscriptions/", StringComparison.OrdinalIgnoreCase) || s.StartsWith(MgIdPrefix, StringComparison.OrdinalIgnoreCase);

    /// <param name="key">HMAC key for the address mapping. Leave it out for a random key, so two packs can't be lined up.</param>
    public SnapshotRedactor(byte[]? key = null) => _key = key ?? RandomNumberGenerator.GetBytes(32);

    public Snapshot Redact(Snapshot original)
    {
        var root = (JsonObject)JsonSerializer.SerializeToNode(original, Snapshot.Json)!;
        root.Remove("paths");
        root.Remove("findings");
        root.Remove("access");   // people's names and UPNs: a redacted copy leaves access data out entirely
        Collect(root);
        _nameRegex = NameRegex(3);
        // Warnings name resources in running text, so there even a two-letter name is replaced.
        _shortNameRegex = NameRegex(2);
        var rewritten = (JsonObject)Rewrite(root, null, null)!;

        var meta = (JsonObject?)rewritten["meta"];
        if (meta is not null)
        {
            meta["scannedBy"] = "";   // the signed-in user's UPN
            meta["redacted"] = true;
            // Warnings quote Azure's error messages, sign-in errors and request paths, which free-text replacement can't be
            // trusted with: they are rebuilt from the original, keeping what AzScope wrote and dropping what it quoted.
            var warnings = new JsonArray();
            foreach (var w in SanitizeWarnings(original.Meta.Warnings)) warnings.Add(w);
            warnings.Add("Redacted copy: names and IP addresses are replaced consistently, so paths and findings match the original estate's shape but not its identifiers.");
            meta["warnings"] = warnings;
        }
        var snap = JsonSerializer.Deserialize<Snapshot>(rewritten.ToJsonString(), Snapshot.Json)!;
        // Policy assignment display names are free text: use the (already rewritten) last segment of the id instead.
        foreach (var p in snap.Inventory.PolicyRules) p.AssignmentName = ResourceIds.NameOf(p.AssignmentId);
        Analyzer.Analyze(snap);
        return snap;
    }

    private Regex? NameRegex(int minLength)
    {
        var names = _names.Keys.Where(k => k.Length >= minLength).OrderByDescending(k => k.Length).Select(Regex.Escape).ToList();
        return names.Count == 0 ? null : new Regex(@"(?<![\w.-])(" + string.Join("|", names) + @")(?![\w-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    // ----- pass 1: learn every identifier -----

    private void Collect(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject o:
                if (o["id"] is JsonValue idv && idv.TryGetValue<string>(out var id))
                {
                    if (IsId(id)) RegisterId(id);
                    else if (Guid.TryParse(id, out _) && o["name"] is JsonValue nv && nv.TryGetValue<string>(out var subName))
                    {
                        Guid_(id);
                        Name(subName, "subscription");   // a SubscriptionInfo
                    }
                }
                foreach (var (k, v) in o)
                {
                    if (IsId(k)) RegisterId(k);
                    // A subscription's management-group ancestry: bare names, the same names as in management-group ids.
                    if (k.Equals("managementGroups", StringComparison.OrdinalIgnoreCase) && v is JsonArray groups)
                        foreach (var g in groups)
                            if (g is JsonValue gv && gv.TryGetValue<string>(out var mg)) ManagementGroup(mg);
                    Collect(v);
                }
                break;
            case JsonArray a:
                foreach (var x in a) Collect(x);
                break;
            case JsonValue v when v.TryGetValue<string>(out var s):
                if (IsId(s)) RegisterId(s);
                else if (Guid.TryParse(s, out _)) Guid_(s);   // tenant and subscription ids wherever they appear
                break;
        }
    }

    private void RegisterId(string id)
    {
        var parts = id.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i + 1 < parts.Length; i++)
        {
            var seg = parts[i];
            if (seg.Equals("subscriptions", StringComparison.OrdinalIgnoreCase)) { Guid_(parts[i + 1]); i++; }
            else if (seg.Equals("resourceGroups", StringComparison.OrdinalIgnoreCase)) { Rg(parts[i + 1]); i++; }
            else if (seg.Equals("providers", StringComparison.OrdinalIgnoreCase)) { i++; }   // the namespace follows
            else if (seg.Equals("managementGroups", StringComparison.OrdinalIgnoreCase)) { ManagementGroup(parts[i + 1]); i++; }
            else { Resource(seg, parts[i + 1]); i++; }
        }
    }

    private string Guid_(string g)
    {
        if (!_guids.TryGetValue(g, out var m))
            _guids[g] = m = $"00000000-0000-4000-8000-{_guids.Count + 1:000000000000}";
        return m;
    }

    /// <summary>
    /// A management group's name, the same pseudonym in ids and in <see cref="SubscriptionInfo.ManagementGroups"/>, so
    /// notScope matching on the copy comes out the same. The tenant root group is named by the tenant id: it maps as that id.
    /// </summary>
    private string ManagementGroup(string name) => Guid.TryParse(name, out _) ? Guid_(name) : Resource("managementGroups", name);

    private string Rg(string rg)
    {
        if (!_rgs.TryGetValue(rg, out var m)) { _rgs[rg] = m = Next("rg"); _names.TryAdd(rg, m); }
        return m;
    }

    private string Resource(string type, string name)
    {
        if (Keep(type, name)) return name;
        var key = $"{type}/{name}";
        if (!_resources.TryGetValue(key, out var m))
        {
            m = _names.TryGetValue(name, out var existing) ? existing : Next(Prefixes.GetValueOrDefault(type, "res"));
            _resources[key] = m;
            _names.TryAdd(name, m);
        }
        return m;
    }

    private string Name(string name, string prefix)
    {
        if (KeptNames.Contains(name) || name.Length == 0 || IsAzurePrivateLinkZone(name)) return name;
        if (!_names.TryGetValue(name, out var m)) _names[name] = m = Next(prefix);
        return m;
    }

    private static bool Keep(string type, string name) =>
        KeptNames.Contains(name) || (type.Equals("privateDnsZones", StringComparison.OrdinalIgnoreCase) && IsAzurePrivateLinkZone(name));

    /// <summary>
    /// The zone names Azure documents for private endpoints (learn.microsoft.com/azure/private-link/private-endpoint-dns),
    /// without the leading "privatelink.": public, US Government and China clouds.
    /// </summary>
    private static readonly HashSet<string> PrivateLinkZones = new(StringComparer.OrdinalIgnoreCase)
    {
        // AI and analytics
        "api.azureml.ms", "notebooks.azure.net", "cognitiveservices.azure.com", "openai.azure.com", "services.ai.azure.com",
        "directline.botframework.com", "token.botframework.com", "sql.azuresynapse.net", "dev.azuresynapse.net", "azuresynapse.net",
        "servicebus.windows.net", "eventhubs.azure.net", "servicebus.azure.net", "datafactory.azure.net", "adf.azure.com",
        "azurehdinsight.net", "analysis.windows.net", "pbidedicated.windows.net", "prod.powerquery.microsoft.com",
        "azuredatabricks.net", "fabric.microsoft.com",
        // Compute and containers
        "batch.azure.com", "wvd.microsoft.com", "azurecr.io",
        // Databases
        "database.windows.net", "documents.azure.com", "sqlx.cosmos.azure.com", "mongo.cosmos.azure.com", "cassandra.cosmos.azure.com",
        "gremlin.cosmos.azure.com", "table.cosmos.azure.com", "analytics.cosmos.azure.com", "postgres.cosmos.azure.com",
        "mongocluster.cosmos.azure.com", "postgres.database.azure.com", "mysql.database.azure.com", "mariadb.database.azure.com",
        "redis.cache.windows.net", "redisenterprise.cache.azure.net", "redis.azure.net",
        // Hybrid, integration, IoT, media
        "his.arc.azure.com", "guestconfiguration.azure.com", "dp.kubernetesconfiguration.azure.com", "eventgrid.azure.net",
        "ts.eventgrid.azure.net", "azure-api.net", "azurehealthcareapis.com", "dicom.azurehealthcareapis.com", "azure-devices.net",
        "azure-devices-provisioning.net", "api.adu.microsoft.com", "azureiotcentral.com", "digitaltwins.azure.net", "media.azure.net",
        "api.videoindexer.ai",
        // Management and security
        "azure-automation.net", "siterecovery.windowsazure.com", "monitor.azure.com", "oms.opinsights.azure.com",
        "ods.opinsights.azure.com", "agentsvc.azure-automation.net", "purview.azure.com", "purviewstudio.azure.com",
        "purview-service.microsoft.com", "prod.migration.windowsazure.com", "azure.com", "grafana.azure.com", "vaultcore.azure.net",
        "managedhsm.azure.net", "azconfig.io", "attest.azure.net",
        // Storage and web
        "blob.core.windows.net", "table.core.windows.net", "queue.core.windows.net", "file.core.windows.net", "web.core.windows.net",
        "dfs.core.windows.net", "afs.azure.net", "search.windows.net", "azurewebsites.net", "service.signalr.net",
        "azurestaticapps.net", "account.maps.azure.com", "webpubsub.azure.com",
        // US Government
        "cognitiveservices.azure.us", "api.ml.azure.us", "notebooks.usgovcloudapi.net", "analysis.usgovcloudapi.net",
        "pbidedicated.usgovcloudapi.net", "servicebus.usgovcloudapi.net", "sql.azuresynapse.usgovcloudapi.net",
        "dev.azuresynapse.usgovcloudapi.net", "azuresynapse.usgovcloudapi.net", "datafactory.azure.us", "adf.azure.us",
        "azurehdinsight.us", "databricks.azure.us", "batch.usgovcloudapi.net", "wvd.azure.us", "azurecr.us",
        "database.usgovcloudapi.net", "documents.azure.us", "mongo.cosmos.azure.us", "cassandra.cosmos.azure.us",
        "gremlin.cosmos.azure.us", "table.cosmos.azure.us", "postgres.database.usgovcloudapi.net", "mysql.database.usgovcloudapi.net",
        "mariadb.database.usgovcloudapi.net", "redis.cache.usgovcloudapi.net", "eventgrid.azure.us", "azure-api.us",
        "workspace.azurehealthcareapis.us", "fhir.azurehealthcareapis.us", "dicom.azurehealthcareapis.us", "azure-devices.us",
        "servicebus.windows.us", "azure-devices-provisioning.us", "azure-automation.us", "prod.migration.windowsazure.us",
        "siterecovery.windowsazure.us", "monitor.azure.us", "adx.monitor.azure.us", "oms.opinsights.azure.us",
        "ods.opinsights.azure.us", "agentsvc.azure-automation.us", "purview.azure.us", "purviewstudio.azure.us",
        "vaultcore.usgovcloudapi.net", "azconfig.azure.us", "blob.core.usgovcloudapi.net", "table.core.usgovcloudapi.net",
        "queue.core.usgovcloudapi.net", "file.core.usgovcloudapi.net", "web.core.usgovcloudapi.net", "dfs.core.usgovcloudapi.net",
        "search.azure.us", "azurewebsites.us",
        // China
        "api.ml.azure.cn", "notebooks.chinacloudapi.cn", "datafactory.azure.cn", "adf.azure.cn", "azurehdinsight.cn",
        "batch.chinacloudapi.cn", "wvd.azure.cn", "database.chinacloudapi.cn", "documents.azure.cn", "mongo.cosmos.azure.cn",
        "cassandra.cosmos.azure.cn", "gremlin.cosmos.azure.cn", "table.cosmos.azure.cn", "postgres.database.chinacloudapi.cn",
        "mysql.database.chinacloudapi.cn", "mariadb.database.chinacloudapi.cn", "redis.cache.chinacloudapi.cn",
        "servicebus.chinacloudapi.cn", "azure-devices.cn", "azure-devices-provisioning.cn", "azure-automation.cn",
        "vaultcore.azure.cn", "blob.core.chinacloudapi.cn", "table.core.chinacloudapi.cn", "queue.core.chinacloudapi.cn",
        "file.core.chinacloudapi.cn", "web.core.chinacloudapi.cn", "dfs.core.chinacloudapi.cn", "afs.azure.cn",
        "chinacloudsites.cn", "signalr.azure.cn",
    };

    /// <summary>Zones Azure names "privatelink.{region}.suffix": the label before the suffix is an Azure region or region code.</summary>
    private static readonly HashSet<string> RegionalPrivateLinkZones = new(StringComparer.OrdinalIgnoreCase)
    {
        "azmk8s.io", "azurecontainerapps.io", "kusto.windows.net", "kusto.windows.cn", "backup.windowsazure.com",
        "backup.windowsazure.us", "prometheus.monitor.azure.com", "azurestaticapps.net",
    };

    // Two to 24 characters for a region or region code; Static Web Apps' partition id is a single digit.
    private static readonly Regex RegionLabel = new(@"^(?:[a-z0-9]{2,24}|[0-9])$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// True for a private DNS zone name Azure itself defines for private endpoints. Only those are kept: a zone someone
    /// named "privatelink.contoso.example" follows the convention but carries the owner's name, so it gets a pseudonym.
    /// </summary>
    public static bool IsAzurePrivateLinkZone(string name)
    {
        const string head = "privatelink.";
        if (!name.StartsWith(head, StringComparison.OrdinalIgnoreCase)) return false;
        var rest = name[head.Length..].TrimEnd('.');
        if (PrivateLinkZones.Contains(rest)) return true;
        var dot = rest.IndexOf('.');
        return dot > 0 && RegionLabel.IsMatch(rest[..dot]) && RegionalPrivateLinkZones.Contains(rest[(dot + 1)..]);
    }

    private string Next(string prefix)
    {
        _counters[prefix] = _counters.GetValueOrDefault(prefix) + 1;
        return $"{prefix}-{_counters[prefix]:00}";
    }

    // ----- pass 2: rewrite -----

    private JsonNode? Rewrite(JsonNode? node, string? key, string? arrayKey)
    {
        switch (node)
        {
            case JsonObject o:
            {
                var copy = new JsonObject();
                foreach (var (k, v) in o)
                {
                    var newKey = IsId(k) ? RewriteId(k) : k;
                    copy[newKey] = Rewrite(v, k, arrayKey);
                }
                return copy;
            }
            case JsonArray a:
            {
                var copy = new JsonArray();
                foreach (var x in a) copy.Add(Rewrite(x, key, key));
                return copy;
            }
            case JsonValue v when v.TryGetValue<string>(out var s):
                return JsonValue.Create(RewriteString(s, key ?? "", arrayKey));
            default:
                return node?.DeepClone();
        }
    }

    private string RewriteString(string s, string key, string? arrayKey)
    {
        if (s.Length == 0 || KeptKeys.Contains(key)) return s;
        if (FqdnKeys.Contains(key)) return Fqdn(s);
        if (IsId(s)) return RewriteId(s);
        // An application security group in an NSG rule's addresses, shown by name.
        if (s.StartsWith("asg:", StringComparison.Ordinal)) return "asg:" + Resource("applicationSecurityGroups", s[4..]);
        // "[ipv6]:port" (a DNS forwarding target): IPAddress.TryParse would accept it but drop the port.
        if (s.StartsWith('[') && s.IndexOf("]:", StringComparison.Ordinal) is var end and > 1 && TryAddress(s[1..end], out var inner)) return $"[{inner}]{s[(end + 1)..]}";
        if (TryAddress(s, out var mapped)) return mapped;
        if (_guids.TryGetValue(s, out var g)) return g;
        if (_names.TryGetValue(s, out var n)) return n;
        if (key.Equals("name", StringComparison.OrdinalIgnoreCase) || key.EndsWith("Name", StringComparison.Ordinal))
            return Name(s, NamePrefix(arrayKey));
        if (key.Equals("addressPrefix", StringComparison.OrdinalIgnoreCase) || key.EndsWith("Prefixes", StringComparison.OrdinalIgnoreCase)
            || key.EndsWith("Addresses", StringComparison.OrdinalIgnoreCase)) return s;   // service tags and "*"
        return FreeText(s);
    }

    private static string NamePrefix(string? arrayKey) => arrayKey?.ToLowerInvariant() switch
    {
        "rules" => "rule", "rulecollections" => "collection", "rulecollectiongroups" or "classicrulecollections" => "group",
        "frontends" => "frontend", "inboundrules" => "lbrule", "routes" => "route", "peerings" => "peer", "subnets" => "snet",
        _ => "name",
    };

    private string RewriteId(string id)
    {
        var parts = id.Split('/');
        for (int i = 0; i + 1 < parts.Length; i++)
        {
            var seg = parts[i];
            if (seg.Length == 0) continue;
            if (seg.Equals("subscriptions", StringComparison.OrdinalIgnoreCase)) { parts[i + 1] = Guid_(parts[i + 1]); i++; }
            else if (seg.Equals("resourceGroups", StringComparison.OrdinalIgnoreCase)) { parts[i + 1] = Rg(parts[i + 1]); i++; }
            else if (seg.Equals("providers", StringComparison.OrdinalIgnoreCase)) { i++; }
            else if (seg.Equals("managementGroups", StringComparison.OrdinalIgnoreCase)) { parts[i + 1] = ManagementGroup(parts[i + 1]); i++; }
            else { parts[i + 1] = Resource(seg, parts[i + 1]); i++; }
        }
        return string.Join('/', parts);
    }

    private string Fqdn(string s)
    {
        if (s.Length == 0 || s == "*") return s;
        bool wildcard = s.StartsWith("*.", StringComparison.Ordinal);
        var host = wildcard ? s[2..] : s;
        if (!_fqdns.TryGetValue(host, out var m)) _fqdns[host] = m = $"host-{_fqdns.Count + 1:00}.example.com";
        return wildcard ? "*." + m : m;
    }

    private string FreeText(string s, bool everyGuid = false)
    {
        // Resource ids inside a sentence, then identifiers that stand alone: GUIDs (the ones this snapshot uses as tenant,
        // subscription or object ids; every one when asked), email-style sign-in names and tenant domains.
        var t = IdInText.Replace(s, m =>
        {
            var id = m.Value.TrimEnd('.');
            return RewriteId(id) + m.Value[id.Length..];
        });
        t = GuidInText.Replace(t, m => everyGuid ? Guid_(m.Value) : _guids.GetValueOrDefault(m.Value, m.Value));
        t = EmailInText.Replace(t, m => Email(m.Value));
        t = TenantDomainInText.Replace(t, "tenant.example");
        t = Ipv4InText.Replace(t, m => TryAddress(m.Value, out var x) ? x : m.Value);
        return _nameRegex is null ? t : _nameRegex.Replace(t, m => _names.GetValueOrDefault(m.Value, m.Value));
    }

    private readonly Dictionary<string, string> _emails = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Each address gets its own stand-in, so two different callers in one pack stay two people.</summary>
    private string Email(string address)
    {
        if (!_emails.TryGetValue(address, out var m)) _emails[address] = m = $"user{_emails.Count + 1}@example.com";
        return m;
    }

    private static readonly Regex IdInText = new(@"(?:/subscriptions/|/providers/Microsoft\.Management/managementGroups/)[^\s'""<>,;()\[\]]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex GuidInText = new(@"(?<![0-9a-fA-F-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F-])", RegexOptions.CultureInvariant);
    private static readonly Regex EmailInText = new(@"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", RegexOptions.CultureInvariant);
    private static readonly Regex TenantDomainInText = new(@"(?<![\w.-])[\w-]+\.onmicrosoft\.(?:com|us|cn)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // ----- warnings -----

    /// <summary>"…: 403 AuthorizationFailed: The client 'x@contoso.com' with object id …" keeps the status and code only.</summary>
    private static readonly Regex AzureErrorTail = new(@":\s+(?:Microsoft Graph |Log Analytics )?(?<status>\d{3})\s*(?<code>[A-Za-z][\w.]*)?\s*:\s.*$", RegexOptions.Singleline | RegexOptions.CultureInvariant);
    /// <summary>"… couldn't be read (403 AuthorizationFailed: The client …), so …": the same quote, inside brackets.</summary>
    private static readonly Regex AzureErrorInBrackets = new(@"\((?:Microsoft Graph |Log Analytics )?(?<status>\d{3})\s*(?<code>[A-Za-z][\w.]*)?\s*:\s(?:[^()]|\((?<d>)|\)(?<-d>))*?(?(d)(?!))\)", RegexOptions.Singleline | RegexOptions.CultureInvariant);
    /// <summary>An out-of-scope reference whose reason wasn't one of AzScope's own sentences: whatever Azure or the runtime said.</summary>
    private static readonly Regex UnreadTail = new(@"(?<=couldn't be read: )(?!you don't have read access|it is in another Microsoft Entra tenant|the offline collection doesn't hold it|it wasn't found).*$", RegexOptions.Singleline | RegexOptions.CultureInvariant);
    private static readonly Regex MissingExample = new(@", for example .+?(?=\. A script from)", RegexOptions.Singleline | RegexOptions.CultureInvariant);
    private static readonly Regex Subject = new(
        @"(?<=^(?:Effective routes for|Effective NSG rules for|Learned routes for|Network Manager admin rules for|Route Server|Virtual hub|Firewall policy|Out-of-scope reference) |(?<=^Learned routes for \S+) peer )[^\s:,]+",
        RegexOptions.CultureInvariant);
    /// <summary>"… in subscription My Prod Sub: …": a display name can hold spaces, so it runs to the punctuation after it.</summary>
    private static readonly Regex SubscriptionSubject = new(@"(?<= in subscription )[^:,(]+?(?=:|,| \(| couldn't)", RegexOptions.CultureInvariant);
    private static readonly string[] SignIns = ["Azure CLI", "Azure PowerShell", "browser sign-in"];
    private const string SignInSkipped = "Sign-in skipped ";
    private const string CollectionIncomplete = "Offline collection incomplete: ";
    public const string QuoteRemoved = "(the message is left out of a redacted copy)";

    /// <summary>
    /// The warnings a redacted copy carries. AzScope's own wording stays, with names, ids and addresses replaced like
    /// everywhere else. What a warning only quotes is dropped: Azure's error message (it names the caller, the tenant and
    /// the scope), a failed sign-in's error, the collection script's own warnings and an example request path.
    /// </summary>
    public List<string> SanitizeWarnings(IEnumerable<string> warnings)
    {
        var result = new List<string>();
        int scriptWarnings = 0;
        foreach (var w in warnings)
        {
            if (w.StartsWith(CollectionIncomplete, StringComparison.Ordinal)) { scriptWarnings++; continue; }
            if (w.StartsWith(SignInSkipped, StringComparison.Ordinal))
            {
                var which = SignIns.FirstOrDefault(n => w.AsSpan(SignInSkipped.Length).StartsWith(n, StringComparison.Ordinal)) ?? "a cached sign-in";
                result.Add($"{SignInSkipped}{which} {QuoteRemoved}.");
                continue;
            }
            var t = MissingExample.Replace(w, "");
            t = AzureErrorInBrackets.Replace(t, m => $"(Azure answered {m.Groups["status"].Value}{(m.Groups["code"].Success ? " " + m.Groups["code"].Value : "")}, {QuoteRemoved[1..^1]})");
            t = AzureErrorTail.Replace(t, m => $": Azure answered {m.Groups["status"].Value}{(m.Groups["code"].Success ? " " + m.Groups["code"].Value : "")} {QuoteRemoved}.");
            t = UnreadTail.Replace(t, $"{QuoteRemoved}.");
            // The resource a warning is about, even one the inventory doesn't hold (a reference that couldn't be read).
            t = Subject.Replace(t, m => Name(m.Value, "name"));
            t = SubscriptionSubject.Replace(t, m => Guid.TryParse(m.Value, out _) ? Guid_(m.Value) : Name(m.Value, "subscription"));
            t = FreeText(t, everyGuid: true);
            result.Add(_shortNameRegex is null ? t : _shortNameRegex.Replace(t, m => _names.GetValueOrDefault(m.Value, m.Value)));
        }
        if (scriptWarnings > 0)
            result.Insert(Math.Min(1, result.Count), $"The offline collection was incomplete: the collection script gave {scriptWarnings} warning{(scriptWarnings == 1 ? "" : "s")} {QuoteRemoved}.");
        return result;
    }

    private static readonly Regex Ipv4InText = new(@"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\d.])", RegexOptions.CultureInvariant);
    private static readonly Regex StrictV4 = new(@"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$", RegexOptions.CultureInvariant);

    // ----- addresses -----

    /// <summary>An address, prefix or "a-b" range, mapped. False for anything else (versions, service tags).</summary>
    private bool TryAddress(string s, out string mapped)
    {
        mapped = s;
        var dash = s.IndexOf('-');
        if (dash > 0 && !s.Contains(':') && StrictV4.IsMatch(s[..dash]) && StrictV4.IsMatch(s[(dash + 1)..])
            && TryAddress(s[..dash], out var a) && TryAddress(s[(dash + 1)..], out var b)) { mapped = $"{a}-{b}"; return true; }
        bool v4 = StrictV4.IsMatch(s);
        bool v6 = !v4 && s.Contains(':') && IPAddress.TryParse(s.Split('/')[0], out var ip6) && ip6.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        if (!(v4 || v6) || !IpPrefix.TryParse(s, out var p)) return false;
        var outNet = Map(p.Network, p.IsV6) & MaskOf(p.Length, p.Bits);
        var q = new IpPrefix(outNet, p.Length, p.IsV6);
        mapped = s.Contains('/') ? q.ToString() : q.FirstAddress;
        return true;
    }

    private static BigInteger MaskOf(int len, int bits) =>
        len == 0 ? BigInteger.Zero : (((BigInteger.One << len) - 1) << (bits - len));

    /// <summary>Prefix-preserving: output bit i depends only on input bits 0..i, so shared prefixes stay shared.</summary>
    private BigInteger Map(BigInteger addr, bool v6)
    {
        int bits = v6 ? 128 : 32;
        int keep = v6 ? 16 : KeepBits((uint)addr);
        if (keep >= bits) return addr;
        var result = addr;
        Span<byte> buf = stackalloc byte[17];
        using var h = new HMACSHA256(_key);
        for (int i = keep; i < bits; i++)
        {
            var prefix = i == 0 ? BigInteger.Zero : addr >> (bits - i);
            buf.Clear();
            buf[0] = (byte)i;
            prefix.TryWriteBytes(buf[1..], out _, isUnsigned: true);
            if ((h.ComputeHash(buf.ToArray())[0] & 1) == 1) result ^= BigInteger.One << (bits - 1 - i);
        }
        return result;
    }

    /// <summary>How many leading bits to keep, so private stays private and Azure's own addresses stay exact.</summary>
    private static int KeepBits(uint a)
    {
        if (a == 0xA83F8110u || (a >> 16) == 0xA9FE || a == 0) return 32;   // 168.63.129.16, 169.254/16, 0.0.0.0
        if ((a >> 24) == 10) return 8;
        if ((a >> 20) == 0xAC1) return 12;                                   // 172.16/12
        if ((a >> 16) == 0xC0A8) return 16;                                  // 192.168/16
        if ((a >> 22) == 0x191) return 10;                                   // 100.64/10
        return 8;
    }
}
