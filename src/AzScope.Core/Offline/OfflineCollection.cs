using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Azure.Core;
using AzScope.Core.Discovery;
using AzScope.Core.Model;

namespace AzScope.Core.Offline;

/// <summary>What the offline collection script reads.</summary>
public sealed class CollectionScriptOptions
{
    /// <summary>One subscription id. Nothing outside it is listed or read (except references, when followed).</summary>
    public string? Subscription { get; set; }
    /// <summary>Several subscription ids. Empty, with no single one, means every subscription az can see.</summary>
    public List<string> Subscriptions { get; set; } = [];
    /// <summary>Effective routes and NSG rules per subnet and BGP-learned routes (needs the custom role).</summary>
    public bool EffectiveState { get; set; }
    /// <summary>Read resources outside the scope that something in it points at, by id.</summary>
    public bool FollowReferences { get; set; }
    /// <summary>From how many subscriptions Defender for Cloud is read through Resource Graph; null for the default (-DefenderGraphFrom).</summary>
    public int? DefenderGraphFrom { get; set; }
}

/// <summary>
/// Generates the offline collection script: PowerShell 7 that calls only read-only Azure CLI commands and writes a zip
/// of the responses. The same discovery code a live scan uses then replays that zip (<see cref="OfflineImport"/>), so
/// an imported snapshot matches a live scan of the same estate.
/// </summary>
public static class CollectionScript
{
    private static readonly Regex Guid = new("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$");

    /// <summary>What a collection can't give that a live scan can, shown with the script and on every imported snapshot.</summary>
    public static readonly string[] Limits =
    [
        "Only the tenant the Azure CLI is signed in to is read. For another tenant, run az login --tenant <id> and collect again.",
        "B2B guest access isn't recorded, so subscriptions read as a guest show as your own directory's.",
        "The snapshot is as of the collection. Refresh from ARM in the app needs a live sign-in.",
    ];

    /// <summary>The module this script collects. Each module (network now, RBAC later) has its own script and imports on its own.</summary>
    public const string Module = "network";

    /// <summary>The file name the script is published under, next to each release.</summary>
    public const string FileName = "collect-network.ps1";

    public static string PowerShell(CollectionScriptOptions o)
    {
        var single = o.Subscription?.Trim() ?? "";
        if (single.Length > 0 && !Guid.IsMatch(single))
            throw new ArgumentException($"\"{single}\" is not a subscription id. Use the subscription GUID (az account show --query id -o tsv).");
        var many = o.Subscriptions.Select(s => s.Trim()).Where(s => s.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (many.FirstOrDefault(s => !Guid.IsMatch(s)) is { } bad) throw new ArgumentException($"\"{bad}\" is not a subscription id.");
        if (single.Length > 0 && many.Count > 0) throw new ArgumentException("Give one subscription or a list, not both.");

        using var stream = typeof(CollectionScript).Assembly.GetManifestResourceStream("offline/collect.ps1")
            ?? throw new InvalidOperationException("The collection script template is missing.");
        var template = new StreamReader(stream).ReadToEnd();

        var scope = single.Length > 0 ? $"the single subscription {single}. No other subscription is listed."
            : many.Count > 0 ? $"{many.Count} subscription{(many.Count == 1 ? "" : "s")}: {string.Join(", ", many)}."
            : "every subscription the Azure CLI's sign-in can see in its tenant.";
        if (o.FollowReferences) scope += " Resources outside it that it points at (peered VNets, parent firewall policies, IP groups) are read by id.";
        var effectiveDoc = o.EffectiveState
            ? "  az network nic show-effective-route-table, az network nic list-effective-nsg, az network vnet-gateway list-learned-routes\n" +
              "                                                    effective routes and NSG rules (one running-VM NIC per subnet)\n" +
              "                                                    and BGP-learned routes (needs the Network Effective State Reader role)"
            : "  (Effective routes and BGP-learned routes are off in this script.)";

        var text = template
            .Replace("__MODULE__", Module)
            .Replace("__TOOL_VERSION__", typeof(CollectionScript).Assembly.GetName().Version?.ToString(3) ?? "0.0.0")
            .Replace("__GENERATED_AT__", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm 'UTC'"))
            .Replace("__EFFECTIVE_DOC__", effectiveDoc)
            .Replace("__SCOPE_DOC__", scope)
            .Replace("__SUBSCRIPTION__", single.ToLowerInvariant())
            .Replace("__SUBSCRIPTIONS__", string.Join(", ", many.Select(s => $"'{s.ToLowerInvariant()}'")))
            .Replace("__EFFECTIVE__", o.EffectiveState ? "true" : "false")
            .Replace("__FOLLOW__", o.FollowReferences ? "true" : "false")
            .Replace("__API_NETWORK__", ApiVersions.Network)
            .Replace("__API_GRAPH__", ApiVersions.ResourceGraph)
            .Replace("__API_RESOURCES__", ApiVersions.Resources)
            .Replace("__API_AUTHORIZATION__", ApiVersions.Authorization)
            .Replace("__API_SQL__", ApiVersions.Sql)
            .Replace("__API_POSTGRESQL__", ApiVersions.PostgreSql)
            .Replace("__API_MYSQL__", ApiVersions.MySql)
            .Replace("__API_MESSAGING__", ApiVersions.Messaging)
            .Replace("__API_WEB__", ApiVersions.Web)
            .Replace("__API_CDN_ROUTES__", ApiVersions.CdnRoutes)
            .Replace("__API_CDN__", ApiVersions.Cdn)
            .Replace("__API_DNS__", ApiVersions.Dns)
            .Replace("__POLICY_SUMMARY_TEMPLATE__", DiscoveryService.PolicySummaryPath("{id}"))
            .Replace("__POLICY_ASSIGNMENTS_TEMPLATE__", DiscoveryService.PolicyAssignmentsPath("{id}"))
            .Replace("__POLICY_SET_TEMPLATE__", DiscoveryService.PolicySetPath("{id}"))
            .Replace("__DEFENDER_TEMPLATE__", DiscoveryService.DefenderAssessmentsPath("{id}"))
            .Replace("__DEFENDER_GRAPH_FROM__", (o.DefenderGraphFrom ?? DiscoveryService.DefenderGraphFromDefault).ToString(System.Globalization.CultureInfo.InvariantCulture))
            .Replace("__DEFENDER_GRAPH_QUERY__", DiscoveryService.DefenderGraphQuery)
            .Replace("__GRAPH_QUERY__", DiscoveryService.GraphQuery);
        return text.Replace("\r\n", "\n");
    }
}

public sealed class CollectionManifest
{
    public int Format { get; set; }
    /// <summary>Access collections: whether Microsoft Graph was "read", "refused" or "skipped".</summary>
    public string? Directory { get; set; }
    /// <summary>Access collections: whether Entra roles and Conditional Access were "read" or "skipped" (null before they were collected).</summary>
    public string? Entra { get; set; }
    /// <summary>Access collections: -TenantOnly, so Entra was read and no subscription was.</summary>
    public bool TenantOnly { get; set; }
    /// <summary>Access collections: whether resource groups and resources were "read" or "skipped" (null in older collections, which didn't list them).</summary>
    public string? Resources { get; set; }
    /// <summary>"read" when the access script read deny assignments; null in collections made before it did.</summary>
    public string? DenyAssignments { get; set; }
    /// <summary>Access collections: -ManagementGroup, so Azure RBAC was read for every subscription under it.</summary>
    public string? ManagementGroup { get; set; }
    /// <summary>Access collections: the start of the audit-log window read for the least-privilege review, or null when it wasn't.</summary>
    public DateTimeOffset? AuditSince { get; set; }
    public int AuditDays { get; set; }
    public string Tool { get; set; } = "";
    /// <summary>Which module's script made it: "network", "access", or empty in collections from before modules had names (network).</summary>
    public string Module { get; set; } = "";
    public string GeneratedBy { get; set; } = "";
    public DateTimeOffset CollectedAt { get; set; }
    public string User { get; set; } = "";
    public string TenantId { get; set; } = "";
    public string AzCliVersion { get; set; } = "";
    public string? Subscription { get; set; }
    public List<string> Subscriptions { get; set; } = [];
    public bool EffectiveState { get; set; }
    public bool FollowReferences { get; set; }
    /// <summary>Network collections: true when the script read PaaS public endpoints (false in collections from older scripts).</summary>
    public bool Paas { get; set; }
    /// <summary>Network collections: true when the script read web apps, AKS, API Management and Front Door (false in older scripts).</summary>
    public bool EntryPoints { get; set; }
    /// <summary>
    /// Network collections: true when the script read Front Door routes, custom domains and WAF scope per endpoint
    /// (false in older scripts, whose imports keep the profile-level WAF view).
    /// </summary>
    public bool FrontDoorRoutes { get; set; }
    /// <summary>True when the script's Resource Graph query included Network Watcher flow logs.</summary>
    public bool FlowLogs { get; set; }
    /// <summary>True when the script read Azure Policy compliance and assignments.</summary>
    public bool Policies { get; set; }
    /// <summary>True when the script read Defender for Cloud recommendations.</summary>
    public bool Defender { get; set; }
    /// <summary>
    /// From how many subscriptions the script read Defender for Cloud through Resource Graph. Null in collections made
    /// before it could, which always listed each subscription's assessments.
    /// </summary>
    public int? DefenderGraphFrom { get; set; }
    /// <summary>Network collections with effective state: true when the script read Network Manager admin rules (false in older scripts).</summary>
    public bool AdminRules { get; set; }
    /// <summary>What made the collection incomplete, such as a list page that couldn't be read.</summary>
    public List<string> Warnings { get; set; } = [];
    public List<RecordedCall> Calls { get; set; } = [];
}

public sealed class RecordedCall
{
    public string Method { get; set; } = "GET";
    public string Path { get; set; } = "";
    public int Status { get; set; }
    public string File { get; set; } = "";
    /// <summary>
    /// Resource Graph calls: which query the page answers, "defender" for <see cref="DiscoveryService.DefenderGraphQuery"/>,
    /// null for the resources query. The replay serves each query only its own pages.
    /// </summary>
    public string? Query { get; set; }
    [JsonIgnore] public string Body { get; set; } = "";
}

/// <summary>
/// Turns an offline collection (the zip, its folder, or its manifest.json) into a snapshot by running the normal scan
/// against the recorded responses instead of Azure. Nothing is sent anywhere: the replay answers every request.
/// </summary>
public static class OfflineImport
{
    public const string FormatName = "AzScope offline collection";
    /// <summary>The name collections carried before the product was renamed. They still import.</summary>
    public const string LegacyFormatName = "AzureAnalyzer offline collection";
    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    /// <summary>
    /// Collections are files people send each other, so a crafted one mustn't exhaust memory: a zip entry that
    /// unpacks past this (a "zip bomb") is refused. The biggest real response files are a few MB.
    /// </summary>
    public const long MaxFileBytes = 256L * 1024 * 1024;
    /// <summary>The most a whole collection may unpack to.</summary>
    public const long MaxTotalBytes = 1024L * 1024 * 1024;

    public static async Task<Snapshot> ImportAsync(string path, IProgress<string>? progress = null, CancellationToken ct = default, IProgress<ScanProgress>? steps = null)
    {
        var manifest = Load(path);
        if (IsAccess(manifest))
            throw new InvalidDataException("This is an identity (Access) collection, not a network one. Import it in the Identity section (or azscope identity import).");
        progress?.Report($"Importing {manifest.Calls.Count} recorded reads from {manifest.CollectedAt:dd MMM yyyy HH:mm} UTC");
        var replay = new ReplayHandler(manifest.Calls);
        var options = new ScanOptions
        {
            SingleSubscription = string.IsNullOrWhiteSpace(manifest.Subscription) ? null : manifest.Subscription,
            SubscriptionIds = manifest.Subscriptions,
            IncludeEffectiveState = manifest.EffectiveState,
            ReadAdminRules = manifest.AdminRules,
            ReadFrontDoorRoutes = manifest.FrontDoorRoutes,
            FollowReferences = manifest.FollowReferences,
            DefenderGraphFrom = manifest.DefenderGraphFrom ?? int.MaxValue,
            AuthDescription = $"Offline collection (Azure CLI {manifest.AzCliVersion})".Replace(" ()", ""),
            TenantId = manifest.TenantId.Length > 0 ? manifest.TenantId : null,
        };
        using var arm = new ArmClient(new RecordedUser(manifest.User, manifest.TenantId), options.SingleSubscription, inner: replay);
        var snap = await new DiscoveryService(arm, progress, steps).ScanAsync(options, ct);

        snap.Meta.TakenAt = manifest.CollectedAt;
        if (!manifest.Paas)
        {
            // An older script didn't ask Resource Graph for PaaS resources, so an empty list means "not read", not "none".
            snap.Inventory.PaasRead = false;
            snap.Inventory.PaasServices.Clear();
        }
        if (!manifest.EntryPoints)
        {
            snap.Inventory.EntryPointsRead = false;
            (snap.Inventory.WebApps, snap.Inventory.AksClusters, snap.Inventory.ApiManagement, snap.Inventory.FrontDoors) = ([], [], [], []);
            (snap.Inventory.FrontDoorWafPolicies, snap.Inventory.ContainerAppsEnvironments, snap.Inventory.AppServiceEnvironments) = ([], [], []);
        }
        if (!manifest.FlowLogs) { snap.Inventory.FlowLogsRead = false; snap.Inventory.FlowLogs.Clear(); }
        if (!manifest.Defender)
        {
            snap.Inventory.DefenderRead = false; snap.Inventory.DefenderRecommendations.Clear();
            snap.Meta.Warnings.RemoveAll(w => w.StartsWith("Defender for Cloud recommendations couldn't be read", StringComparison.Ordinal));
        }
        if (!manifest.Policies)
        {
            snap.Inventory.PoliciesRead = false; snap.Inventory.PolicyRules.Clear();
            snap.Meta.Warnings.RemoveAll(w => w.StartsWith("Azure Policy couldn't be read", StringComparison.Ordinal));
        }
        snap.Meta.ScannedBy = manifest.User;
        snap.Meta.Warnings.Insert(0, $"Imported from an offline collection made with the Azure CLI on {manifest.CollectedAt:dd MMM yyyy HH:mm} UTC. AzScope didn't connect to Azure.");
        for (var i = 0; i < manifest.Warnings.Count; i++) snap.Meta.Warnings.Insert(1 + i, $"Offline collection incomplete: {manifest.Warnings[i]}");
        foreach (var limit in CollectionScript.Limits) snap.Meta.Warnings.Add($"Offline collection: {limit}");
        if (replay.Missing.Count > 0)
            snap.Meta.Warnings.Add($"{replay.Missing.Count} read{(replay.Missing.Count == 1 ? " was" : "s were")} not in the collection and show as not readable, for example {replay.Missing[0]}. A script from this version of AzScope collects them.");
        return snap;
    }

    public static bool IsAccess(CollectionManifest m) => string.Equals(m.Module, Access.AccessCollectionScript.Module, StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the collection at this path is an identity (Access) one rather than a network one.</summary>
    public static bool IsIdentityCollection(string path) => IsAccess(Load(path));

    /// <summary>Imports an identity (Access) collection as its own <see cref="IdentitySnapshot"/>. Network collections are refused.</summary>
    public static async Task<IdentitySnapshot> ImportIdentityAsync(string path, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var manifest = Load(path);
        if (!IsAccess(manifest)) throw new InvalidDataException("This is a network collection, not an identity one. Import it in the Network section.");
        progress?.Report($"Importing an identity collection from {manifest.CollectedAt:dd MMM yyyy HH:mm} UTC");
        var report = await Access.AccessImport.ReadAsync(manifest, progress, ct);
        return Access.AccessImport.ToIdentity(report, manifest);
    }

    /// <summary>Reads the manifest and every recorded response, from a zip, its folder or its manifest.json.</summary>
    public static CollectionManifest Load(string path)
    {
        Func<string, string?> read;
        ZipArchive? zip = null;
        long total = 0;
        try
        {
            if (Directory.Exists(path)) read = f => SafeRead(path, f, ref total);
            else if (path.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) read = f => SafeRead(Path.GetDirectoryName(Path.GetFullPath(path))!, f, ref total);
            else
            {
                zip = ZipFile.OpenRead(path);
                var root = zip.Entries.FirstOrDefault(e => e.FullName.Replace('\\', '/').EndsWith("manifest.json", StringComparison.OrdinalIgnoreCase))?.FullName.Replace('\\', '/');
                var prefix = root is null ? "" : root[..^"manifest.json".Length];
                var entries = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
                foreach (var e in zip.Entries) entries.TryAdd(e.FullName.Replace('\\', '/'), e);
                read = f =>
                {
                    if (!entries.TryGetValue(prefix + f, out var e)) return null;
                    using var s = e.Open();
                    return ReadCapped(s, f, ref total);
                };
            }
            var text = read("manifest.json") ?? throw new InvalidDataException("This isn't an offline collection: it has no manifest.json.");
            var manifest = JsonSerializer.Deserialize<CollectionManifest>(text, Json) ?? throw new InvalidDataException("The collection's manifest.json is empty.");
            if (!manifest.Tool.Equals(FormatName, StringComparison.OrdinalIgnoreCase) && !manifest.Tool.Equals(LegacyFormatName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("This isn't an AzScope offline collection.");
            if (manifest.Module.Length > 0 && !manifest.Module.Equals(CollectionScript.Module, StringComparison.OrdinalIgnoreCase) && !IsAccess(manifest))
                throw new InvalidDataException($"This is a {manifest.Module} collection, which this version of AzScope can't import. Update AzScope.");
            if (manifest.Format != 1)
                throw new InvalidDataException($"This collection uses format {manifest.Format}, which this version of AzScope can't read. Update AzScope.");
            if (manifest.Calls is null || manifest.Calls.Any(c => c is null || string.IsNullOrEmpty(c.File) || c.Path is null || c.Method is null))
                throw new InvalidDataException("The collection's manifest.json is damaged: a recorded call has no file, path or method.");
            foreach (var c in manifest.Calls)
                c.Body = read(c.File) ?? throw new InvalidDataException($"The collection is missing {c.File}.");
            return manifest;
        }
        finally { zip?.Dispose(); }
    }

    private static string? SafeRead(string dir, string file, ref long total)
    {
        var root = Path.GetFullPath(dir);
        if (!Path.EndsInDirectorySeparator(root)) root += Path.DirectorySeparatorChar;   // a drive root already ends in one
        var full = Path.GetFullPath(Path.Combine(dir, file));
        // No paths out of the folder: the separator stops "..\collection-other\x" passing as inside "collection".
        if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return null;
        if (!File.Exists(full)) return null;
        using var s = File.OpenRead(full);
        return ReadCapped(s, file, ref total);
    }

    /// <summary>
    /// Reads one file of the collection as UTF-8, counting the bytes actually read (a zip entry's declared size can
    /// lie), and refuses it past <see cref="MaxFileBytes"/> or once the collection passes <see cref="MaxTotalBytes"/>.
    /// </summary>
    private static string ReadCapped(Stream s, string file, ref long total)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        long size = 0;
        int n;
        while ((n = s.Read(chunk, 0, chunk.Length)) > 0)
        {
            size += n;
            if (size > MaxFileBytes)
                throw new InvalidDataException($"{file} in the collection is larger than {MaxFileBytes / (1024 * 1024)} MB unpacked, so the collection isn't imported.");
            if (total + size > MaxTotalBytes)
                throw new InvalidDataException($"The collection is larger than {MaxTotalBytes / (1024 * 1024)} MB unpacked, so it isn't imported.");
            buffer.Write(chunk, 0, n);
        }
        total += size;
        return new StreamReader(new MemoryStream(buffer.GetBuffer(), 0, (int)buffer.Length), Encoding.UTF8).ReadToEnd();
    }

    /// <summary>Stands in for the signed-in user: an unsigned token that carries only the collector's name and tenant.</summary>
    internal sealed class RecordedUser(string user, string tenant) : TokenCredential
    {
        private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        private string Jwt => $"{B64("{\"alg\":\"none\"}")}.{B64(JsonSerializer.Serialize(new Dictionary<string, string> { ["upn"] = user, ["tid"] = tenant, ["scp"] = "user_impersonation" }))}.";
        public override AccessToken GetToken(TokenRequestContext r, CancellationToken ct) => new(Jwt, DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext r, CancellationToken ct) => new(GetToken(r, ct));
    }
}

/// <summary>
/// Answers ARM requests from a recorded collection. Pages of a list are served under the paths they were read from,
/// Resource Graph pages are merged and filtered to the subscriptions asked for, and a request that wasn't recorded
/// gets a 404 so the scan treats it as not readable. Failures recorded as throttling or server errors come back as
/// 424 so the replay doesn't wait to retry them.
/// </summary>
public sealed class ReplayHandler : HttpMessageHandler
{
    private readonly Dictionary<string, RecordedCall> _calls = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<RecordedCall> _graph = [];
    private readonly List<RecordedCall> _actions = [];

    /// <summary>Requests that weren't in the collection.</summary>
    public List<string> Missing { get; } = [];

    public ReplayHandler(IEnumerable<RecordedCall> calls)
    {
        foreach (var c in calls)
        {
            if (c.Path.Contains("/providers/Microsoft.ResourceGraph/resources", StringComparison.OrdinalIgnoreCase)) { _graph.Add(c); continue; }
            if (c.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)) _actions.Add(c);
            _calls[Key(c.Method, c.Path)] = c;
        }
    }

    private static string Key(string method, string pathAndQuery) => $"{method.ToUpperInvariant()} {Uri.UnescapeDataString(pathAndQuery)}";

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var path = request.RequestUri!.PathAndQuery;
        if (request.Method == HttpMethod.Post && request.RequestUri.AbsolutePath.EndsWith("/providers/Microsoft.ResourceGraph/resources", StringComparison.OrdinalIgnoreCase))
            return Graph(request.Content is null ? "{}" : await request.Content.ReadAsStringAsync(ct));
        if (_calls.TryGetValue(Key(request.Method.Method, path), out var call)) return Respond(call.Status, call.Body);

        // Effective state: when Azure refused the action in a subscription, refuse every other NIC or gateway there too,
        // as a live scan would see (the script stops asking after the first refusal).
        if (request.Method == HttpMethod.Post)
        {
            var action = request.RequestUri.AbsolutePath.Split('/')[^1];
            var sub = ResourceIds.SubscriptionOf(request.RequestUri.AbsolutePath);
            var refused = _actions.FirstOrDefault(c => c.Status == 403 && c.Path.Split('?')[0].EndsWith("/" + action, StringComparison.OrdinalIgnoreCase)
                                                       && ResourceIds.SubscriptionOf(c.Path).Equals(sub, StringComparison.OrdinalIgnoreCase));
            if (refused is not null) return Respond(403, refused.Body);
        }
        lock (Missing) Missing.Add($"{request.Method} {request.RequestUri.AbsolutePath}");
        return Respond(404, """{"error":{"code":"NotCollected","message":"This read isn't in the offline collection."}}""");
    }

    /// <summary>Which recorded Resource Graph query a request body asks: "defender" or null (the resources query).</summary>
    public static string? GraphQueryKind(string? query) =>
        query?.TrimStart().StartsWith("securityresources", StringComparison.OrdinalIgnoreCase) == true ? "defender" : null;

    private HttpResponseMessage Graph(string requestBody)
    {
        using var req = JsonDocument.Parse(requestBody);
        var wanted = req.RootElement.TryGetProperty("subscriptions", out var s) && s.ValueKind == JsonValueKind.Array
            ? s.EnumerateArray().Select(x => x.GetString() ?? "").ToHashSet(StringComparer.OrdinalIgnoreCase) : [];
        var kind = GraphQueryKind(req.RootElement.TryGetProperty("query", out var q) && q.ValueKind == JsonValueKind.String ? q.GetString() : null);
        var pages = _graph.Where(g => string.Equals(g.Query, kind, StringComparison.OrdinalIgnoreCase)).ToList();
        var ok = pages.Where(g => g.Status == 200).ToList();
        // The Defender query counts as a whole: when any page failed, the script fell back to per-subscription lists,
        // so the replay must refuse it too, even if earlier batches (over 1,000 subscriptions) were read.
        if (kind == "defender" && pages.FirstOrDefault(g => g.Status != 200) is { } partial) return Respond(partial.Status, partial.Body);
        if (ok.Count == 0)
            return pages.FirstOrDefault() is { } failed ? Respond(failed.Status, failed.Body)
                : Respond(404, """{"error":{"code":"NotCollected","message":"The Resource Graph query isn't in the offline collection."}}""");

        using var output = new MemoryStream();
        using (var w = new Utf8JsonWriter(output))
        {
            w.WriteStartObject();
            w.WriteStartArray("data");
            int count = 0;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var page in ok)
            {
                using var doc = JsonDocument.Parse(page.Body);
                if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array) continue;
                foreach (var row in data.EnumerateArray())
                {
                    var sub = row.TryGetProperty("subscriptionId", out var sid) ? sid.GetString() ?? "" : "";
                    var id = row.TryGetProperty("id", out var rid) ? rid.GetString() ?? "" : "";
                    if (wanted.Count > 0 && !wanted.Contains(sub)) continue;
                    if (!seen.Add(id)) continue;
                    row.WriteTo(w);
                    count++;
                }
            }
            w.WriteEndArray();
            w.WriteNumber("count", count);
            w.WriteEndObject();
        }
        return Respond(200, Encoding.UTF8.GetString(output.ToArray()));
    }

    private static HttpResponseMessage Respond(int status, string body)
    {
        if (status is 429 or >= 500) status = 424;   // recorded as failed; don't make the replay wait and retry
        return new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
