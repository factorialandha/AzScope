using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using AzScope.Core.Auth;

namespace AzScope.Core.Discovery;

public static class ApiVersions
{
    public const string Network = "2024-05-01";
    public const string ResourceGraph = "2024-04-01";
    public const string Resources = "2022-12-01";
    public const string Authorization = "2022-04-01";
    /// <summary>PaaS firewall rules: SQL servers, PostgreSQL and MySQL flexible servers, Service Bus and Event Hubs namespaces.</summary>
    public const string Sql = "2021-11-01";
    public const string PostgreSql = "2022-12-01";
    public const string MySql = "2021-05-01";
    public const string Messaging = "2021-11-01";
    /// <summary>App Service site config (access restrictions only) and Front Door Standard/Premium endpoints, routes and origins.</summary>
    public const string Web = "2023-12-01";
    public const string Cdn = "2024-02-01";
    /// <summary>
    /// Front Door routes, custom domains and security policies for the per-endpoint WAF view: the first GA version whose
    /// security policies say route-scope and profile-level WAF attachments.
    /// </summary>
    public const string CdnRoutes = "2026-07-01";
    /// <summary>DNS Private Resolver inbound endpoints, forwarding rules and ruleset VNet links.</summary>
    public const string Dns = "2022-07-01";
    /// <summary>Azure Policy: assignments that apply to a subscription, and the latest compliance summary.</summary>
    public const string Policy = "2023-04-01";
    public const string PolicyInsights = "2019-10-01";
    /// <summary>Defender for Cloud recommendations (assessments).</summary>
    public const string Security = "2021-06-01";

    public static Dictionary<string, string> All => new()
    {
        ["Microsoft.Network"] = Network,
        ["Microsoft.ResourceGraph"] = ResourceGraph,
        ["Microsoft.Resources"] = Resources,
        ["Microsoft.Authorization"] = Authorization,
        ["Microsoft.Sql"] = Sql,
        ["Microsoft.DBforPostgreSQL"] = PostgreSql,
        ["Microsoft.DBforMySQL"] = MySql,
        ["Microsoft.ServiceBus/EventHub"] = Messaging,
        ["Microsoft.Web"] = Web,
        ["Microsoft.Cdn"] = Cdn,
        ["Microsoft.Cdn (routes, WAF scope)"] = CdnRoutes,
        ["Microsoft.Network (DNS resolver)"] = Dns,
    };
}

public class ArmException(HttpStatusCode status, string message, string? code = null) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
    public string? Code { get; } = code;
    public bool IsForbidden => Status == HttpStatusCode.Forbidden;
    /// <summary>The token was refused (expired or revoked): sign in again and resume. Not a token for the wrong tenant.</summary>
    public bool IsUnauthorized => Status == HttpStatusCode.Unauthorized && !IsWrongTenant;
    /// <summary>
    /// The resource is in a tenant the token isn't for (a peered VNet or a hub in another directory). Signing in again
    /// doesn't help, so the scan treats it like a refused read of that one resource.
    /// </summary>
    public bool IsWrongTenant => Status == HttpStatusCode.Unauthorized
        && (Code is "InvalidAuthenticationTokenTenant" || Message.Contains("InvalidAuthenticationTokenTenant", StringComparison.Ordinal));
}

public sealed class ReadOnlyViolationException(string message) : InvalidOperationException(message);
public sealed class ScopeViolationException(string message) : InvalidOperationException(message);

/// <summary>
/// The tool never writes to Azure. Every request goes through this allow-list: GET anywhere under
/// ARM, and POST only to Resource Graph and the named read-only "action" endpoints.
/// </summary>
public sealed class ReadOnlyGuardHandler : DelegatingHandler
{
    private static readonly Regex[] AllowedPosts =
    [
        new(@"^/providers/Microsoft\.ResourceGraph/resources$", RegexOptions.IgnoreCase),
        new(@"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Network/networkInterfaces/[^/]+/(effectiveRouteTable|effectiveNetworkSecurityGroups)$", RegexOptions.IgnoreCase),
        new(@"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Network/virtualNetworkGateways/[^/]+/(getLearnedRoutes|getBgpPeerStatus)$", RegexOptions.IgnoreCase),
        new(@"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Network/expressRouteCircuits/[^/]+/peerings/[^/]+/routeTables(Summary)?/[^/]+$", RegexOptions.IgnoreCase),
        new(@"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Network/virtualHubs/[^/]+/effectiveRoutes$", RegexOptions.IgnoreCase),
        new(@"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Network/virtualHubs/[^/]+/bgpConnections/[^/]+/learnedRoutes$", RegexOptions.IgnoreCase),
        new(@"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Network/virtualNetworks/[^/]+/listNetworkManagerEffectiveSecurityAdminRules$", RegexOptions.IgnoreCase),
        // Network Watcher point checks run from the Reachability tab (G16): diagnostics that change nothing.
        new(@"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Network/networkWatchers/[^/]+/(nextHop|ipFlowVerify)$", RegexOptions.IgnoreCase),
        // Azure Policy compliance summary (a read: Microsoft.PolicyInsights/policyStates/summarize/read).
        new(@"^/subscriptions/[^/]+/providers/Microsoft\.PolicyInsights/policyStates/latest/summarize$", RegexOptions.IgnoreCase),
    ];

    // Never read secrets, even where the user's role would allow it (R-RBAC-4).
    // App Service config pages that hold secrets (app settings, connection strings, publishing and auth credentials) are refused too.
    private static readonly Regex Forbidden = new(@"/(sharedkey|listKeys|vpnclientconnectionhealth|generatevpnclientpackage|vpnprofilepackageurl|listsecrets|config/(appsettings|connectionstrings|publishingcredentials|authsettings|authsettingsv2|slotConfigNames|metadata|pushsettings|backup|azurestorageaccounts))", RegexOptions.IgnoreCase);

    public static bool IsAllowed(HttpMethod method, string path) =>
        !Forbidden.IsMatch(path) && (method == HttpMethod.Get || (method == HttpMethod.Post && AllowedPosts.Any(r => r.IsMatch(path))));

    /// <summary>
    /// The signed-in user's token only ever goes to Azure Resource Manager over HTTPS. Request paths are built from
    /// resource ids (read from Azure, a checkpoint or a snapshot), and an id that starts with "//host" or is a whole URL
    /// would otherwise send the request, and the bearer token with it, to that host.
    /// </summary>
    public static bool IsArm(Uri? uri) =>
        uri is { IsAbsoluteUri: true } && uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort
        && uri.Host.Equals(ArmClient.Endpoint.Host, StringComparison.OrdinalIgnoreCase) && uri.UserInfo.Length == 0;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (!IsArm(request.RequestUri))
            throw new ReadOnlyViolationException($"Blocked {request.Method} {(request.RequestUri is { IsAbsoluteUri: true } u ? u.Host : "a relative address")}: AzScope only sends requests to {ArmClient.Endpoint.Host}.");
        var path = request.RequestUri!.AbsolutePath;
        if (!IsAllowed(request.Method, path))
            throw new ReadOnlyViolationException($"Blocked {request.Method} {path}: AzScope is read-only.");
        return base.SendAsync(request, ct);
    }
}

/// <summary>
/// In single-subscription mode, refuses any ARM call outside /subscriptions/{id}/, apart from
/// Resource Graph (whose body the client always scopes) and resource ids explicitly followed (R-SUB-2, R-SUB-5).
/// </summary>
public sealed class ScopeGuardHandler(string? subscriptionId) : DelegatingHandler
{
    private readonly HashSet<string> _followed = new(StringComparer.OrdinalIgnoreCase);

    public void AllowResource(string resourceId) => _followed.Add(resourceId.TrimEnd('/'));

    public bool IsAllowed(string path)
    {
        if (subscriptionId is null) return true;
        if (path.Equals("/providers/Microsoft.ResourceGraph/resources", StringComparison.OrdinalIgnoreCase)) return true;
        var prefix = $"/subscriptions/{subscriptionId}";
        if (path.Equals(prefix, StringComparison.OrdinalIgnoreCase) || path.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase)) return true;
        return _followed.Any(id => path.Equals(id, StringComparison.OrdinalIgnoreCase) || path.StartsWith(id + "/", StringComparison.OrdinalIgnoreCase));
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var path = request.RequestUri!.AbsolutePath;
        if (!IsAllowed(path))
            throw new ScopeViolationException($"Blocked {path}: outside the scan scope (subscription {subscriptionId}).");
        if (subscriptionId is not null && request.Method == HttpMethod.Post && path.Contains("ResourceGraph", StringComparison.OrdinalIgnoreCase) && request.Content is not null)
        {
            var body = await request.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(body);
            var subs = doc.RootElement.TryGetProperty("subscriptions", out var s) ? s.EnumerateArray().Select(x => x.GetString()).ToList() : [];
            if (subs.Count != 1 || !string.Equals(subs[0], subscriptionId, StringComparison.OrdinalIgnoreCase))
                throw new ScopeViolationException("Blocked a Resource Graph query that was not limited to the scan subscription.");
        }
        return await base.SendAsync(request, ct);
    }
}

/// <summary>Backs off on 429 and transient 5xx using Retry-After (R-API-2).</summary>
public sealed class RetryHandler(int maxAttempts = 6) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        string? body = request.Content is null ? null : await request.Content.ReadAsStringAsync(ct);
        var media = request.Content?.Headers.ContentType?.MediaType ?? "application/json";
        for (int attempt = 1; ; attempt++)
        {
            if (body is not null) request.Content = new StringContent(body, Encoding.UTF8, media);
            var resp = await base.SendAsync(request, ct);
            bool retry = resp.StatusCode == HttpStatusCode.TooManyRequests || (int)resp.StatusCode is 500 or 502 or 503 or 504;
            if (!retry || attempt >= maxAttempts) return resp;
            var delay = resp.Headers.RetryAfter?.Delta
                ?? (resp.Headers.RetryAfter?.Date is { } d ? d - DateTimeOffset.UtcNow : (TimeSpan?)null)
                ?? TimeSpan.FromSeconds(Math.Min(60, Math.Pow(2, attempt)));
            if (delay < TimeSpan.Zero) delay = TimeSpan.FromSeconds(1);
            resp.Dispose();
            await Task.Delay(delay, ct);
        }
    }
}

/// <summary>
/// Honours Resource Graph's per-user quota (P1-15): when a response says no queries are left in the window
/// (x-ms-user-quota-remaining: 0), the next Resource Graph request waits for x-ms-user-quota-resets-after
/// instead of being throttled with 429s. Other ARM calls are not held up.
/// </summary>
public sealed class GraphQuotaHandler(Func<TimeSpan, CancellationToken, Task>? delay = null) : DelegatingHandler
{
    private readonly Func<TimeSpan, CancellationToken, Task> _delay = delay ?? Task.Delay;
    private DateTimeOffset _notBefore = DateTimeOffset.MinValue;

    public TimeSpan TotalWaited { get; private set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        bool graph = request.RequestUri?.AbsolutePath.Contains("/providers/Microsoft.ResourceGraph/", StringComparison.OrdinalIgnoreCase) == true;
        if (graph)
        {
            var wait = _notBefore - DateTimeOffset.UtcNow;
            if (wait > TimeSpan.Zero)
            {
                TotalWaited += wait;
                await _delay(wait, ct);
            }
        }
        var resp = await base.SendAsync(request, ct);
        if (graph && resp.Headers.TryGetValues("x-ms-user-quota-remaining", out var rem) && int.TryParse(rem.FirstOrDefault(), out var remaining) && remaining <= 0
            && resp.Headers.TryGetValues("x-ms-user-quota-resets-after", out var reset) && TimeSpan.TryParse(reset.FirstOrDefault(), System.Globalization.CultureInfo.InvariantCulture, out var after))
            _notBefore = DateTimeOffset.UtcNow + after;
        return resp;
    }
}

/// <summary>Minimal ARM REST client acting as the signed-in user.</summary>
public sealed class ArmClient : IDisposable
{
    public static readonly Uri Endpoint = new("https://management.azure.com");

    private readonly TokenCredential _credential;
    private readonly HttpClient _http;
    private readonly Dictionary<string, AccessToken> _tokens = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _tokenLock = new(1, 1);
    private readonly SemaphoreSlim _parallel;

    private readonly Dictionary<string, string> _tokenTenant = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, bool> _guestTenants = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The tenant of the token used for a tenant request (null asks for the default tenant).</summary>
    public string? TokenTenant(string? requested) { lock (_tokenTenant) return _tokenTenant.GetValueOrDefault(requested ?? ""); }

    /// <summary>True when the user signed in to this tenant as a B2B guest; null when no token for it was used.</summary>
    public bool? IsGuestIn(string tenantId) { lock (_tokenTenant) return _guestTenants.TryGetValue(tenantId, out var g) ? g : null; }

    public ScopeGuardHandler Scope { get; }
    public GraphQuotaHandler Quota { get; }
    public string? LastUser { get; private set; }

    public ArmClient(TokenCredential credential, string? singleSubscriptionId, int maxParallel = 8, HttpMessageHandler? inner = null)
    {
        _credential = credential;
        _parallel = new SemaphoreSlim(maxParallel, maxParallel);
        Scope = new ScopeGuardHandler(singleSubscriptionId);
        var readOnly = new ReadOnlyGuardHandler { InnerHandler = Scope };
        Quota = new GraphQuotaHandler { InnerHandler = inner ?? new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) } };
        Scope.InnerHandler = new RetryHandler { InnerHandler = Quota };
        _http = new HttpClient(readOnly) { BaseAddress = Endpoint, Timeout = TimeSpan.FromMinutes(3) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("AzScope/0.1");
    }

    private async Task<string> TokenAsync(string? tenantId, CancellationToken ct)
    {
        var key = tenantId ?? "";
        await _tokenLock.WaitAsync(ct);
        try
        {
            if (_tokens.TryGetValue(key, out var t) && t.ExpiresOn > DateTimeOffset.UtcNow.AddMinutes(5)) return t.Token;
            t = await _credential.GetTokenAsync(new TokenRequestContext([DelegatedCredential.ArmScope], tenantId: tenantId), ct);
            if (DelegatedCredential.IsAppToken(t.Token))
                throw new InvalidOperationException("The credential returned an application token. AzScope only runs as the signed-in user.");
            LastUser ??= DelegatedCredential.UserFromToken(t.Token);
            var (tid, guest) = DelegatedCredential.TenantFromToken(t.Token);
            if (tid is not null) { _tokenTenant[key] = tid; _guestTenants[tid] = guest; }
            _tokens[key] = t;
            return t.Token;
        }
        finally { _tokenLock.Release(); }
    }

    public Task<JsonDocument> GetAsync(string pathAndQuery, string? tenantId = null, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Get, pathAndQuery, null, tenantId, ct);

    public Task<JsonDocument> PostAsync(string pathAndQuery, object? body, string? tenantId = null, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Post, pathAndQuery, body, tenantId, ct);

    /// <summary>GET a list and follow nextLink until done.</summary>
    public async Task<List<JsonElement>> GetAllAsync(string pathAndQuery, string? tenantId = null, CancellationToken ct = default)
    {
        var items = new List<JsonElement>();
        string? next = pathAndQuery;
        while (next is not null)
        {
            using var doc = await GetAsync(next, tenantId, ct);
            if (doc.RootElement.TryGetProperty("value", out var v))
                foreach (var e in v.EnumerateArray()) items.Add(e.Clone());
            next = doc.RootElement.TryGetProperty("nextLink", out var n) && n.GetString() is { Length: > 0 } link
                ? new Uri(link).PathAndQuery : null;
        }
        return items;
    }

    /// <summary>POST an action that may answer 202 and poll it to completion (effective routes, learned routes).</summary>
    public async Task<JsonDocument> PostLongRunningAsync(string pathAndQuery, string? tenantId = null, TimeSpan? timeout = null, CancellationToken ct = default, object? body = null)
    {
        await _parallel.WaitAsync(ct);
        try
        {
            using var req = await BuildAsync(HttpMethod.Post, pathAndQuery, body ?? new { }, tenantId, ct);
            using var resp = await _http.SendAsync(req, ct);
            if (resp.StatusCode == HttpStatusCode.OK) return await ReadAsync(resp, ct);
            if (resp.StatusCode != HttpStatusCode.Accepted) throw await ErrorAsync(resp, ct);
            var poll = resp.Headers.Location ?? (resp.Headers.TryGetValues("Azure-AsyncOperation", out var v) ? new Uri(v.First()) : null)
                ?? throw new ArmException(resp.StatusCode, "Long-running operation without a Location header.");
            var deadline = DateTimeOffset.UtcNow + (timeout ?? TimeSpan.FromMinutes(3));
            var wait = resp.Headers.RetryAfter?.Delta ?? TimeSpan.FromSeconds(5);
            while (DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(wait, ct);
                using var preq = await BuildAsync(HttpMethod.Get, poll.PathAndQuery, null, tenantId, ct);
                using var presp = await _http.SendAsync(preq, ct);
                if (presp.StatusCode == HttpStatusCode.OK) return await ReadAsync(presp, ct);
                if (presp.StatusCode != HttpStatusCode.Accepted) throw await ErrorAsync(presp, ct);
            }
            throw new TimeoutException($"Timed out waiting for {pathAndQuery}");
        }
        finally { _parallel.Release(); }
    }

    private async Task<JsonDocument> SendAsync(HttpMethod method, string pathAndQuery, object? body, string? tenantId, CancellationToken ct)
    {
        await _parallel.WaitAsync(ct);
        try
        {
            using var req = await BuildAsync(method, pathAndQuery, body, tenantId, ct);
            using var resp = await _http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode) throw await ErrorAsync(resp, ct);
            return await ReadAsync(resp, ct);
        }
        finally { _parallel.Release(); }
    }

    private async Task<HttpRequestMessage> BuildAsync(HttpMethod method, string pathAndQuery, object? body, string? tenantId, CancellationToken ct)
    {
        var req = new HttpRequestMessage(method, pathAndQuery);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(tenantId, ct));
        if (body is not null)
            req.Content = new StringContent(body as string ?? JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        return req;
    }

    private static async Task<JsonDocument> ReadAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        var s = await resp.Content.ReadAsStringAsync(ct);
        return JsonDocument.Parse(s.Length == 0 ? "{}" : s);
    }

    private static async Task<ArmException> ErrorAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        var text = await resp.Content.ReadAsStringAsync(ct);
        string? code = null; var message = text;
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.TryGetProperty("error", out var e))
            {
                code = e.TryGetProperty("code", out var c) ? c.GetString() : null;
                message = e.TryGetProperty("message", out var m) ? m.GetString() ?? text : text;
            }
        }
        catch (JsonException) { }
        return new ArmException(resp.StatusCode, $"{(int)resp.StatusCode} {code}: {message}", code);
    }

    public void Dispose()
    {
        _http.Dispose();
        _tokenLock.Dispose();
        _parallel.Dispose();
    }
}
