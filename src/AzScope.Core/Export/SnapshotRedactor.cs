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
/// (GatewaySubnet, AzureFirewallSubnet and the like), default NSG rule names and privatelink zone names, because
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
        ["managementGroups"] = "mg",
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
        _nameRegex = _names.Count == 0 ? null : new Regex(
            @"(?<![\w.-])(" + string.Join("|", _names.Keys.Where(k => k.Length >= 3).OrderByDescending(k => k.Length).Select(Regex.Escape)) + @")(?![\w-])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        var rewritten = (JsonObject)Rewrite(root, null, null)!;

        var meta = (JsonObject?)rewritten["meta"];
        if (meta is not null)
        {
            meta["scannedBy"] = "";   // the signed-in user's UPN
            meta["redacted"] = true;
            var warnings = meta["warnings"] as JsonArray ?? [];
            warnings.Add("Redacted copy: names and IP addresses are replaced consistently, so paths and findings match the original estate's shape but not its identifiers.");
            meta["warnings"] = warnings;
        }
        var snap = JsonSerializer.Deserialize<Snapshot>(rewritten.ToJsonString(), Snapshot.Json)!;
        // Policy assignment display names are free text: use the (already rewritten) last segment of the id instead.
        foreach (var p in snap.Inventory.PolicyRules) p.AssignmentName = ResourceIds.NameOf(p.AssignmentId);
        Analyzer.Analyze(snap);
        return snap;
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
        if (KeptNames.Contains(name) || name.Length == 0) return name;
        if (!_names.TryGetValue(name, out var m)) _names[name] = m = Next(prefix);
        return m;
    }

    private static bool Keep(string type, string name) =>
        KeptNames.Contains(name) || (type.Equals("privateDnsZones", StringComparison.OrdinalIgnoreCase) && name.StartsWith("privatelink.", StringComparison.OrdinalIgnoreCase));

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

    private string FreeText(string s)
    {
        var t = Ipv4InText.Replace(s, m => TryAddress(m.Value, out var x) ? x : m.Value);
        return _nameRegex is null ? t : _nameRegex.Replace(t, m => _names.GetValueOrDefault(m.Value, m.Value));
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
