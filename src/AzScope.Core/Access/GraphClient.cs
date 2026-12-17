using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using AzScope.Core.Auth;
using AzScope.Core.Discovery;
using AzScope.Core.Offline;

namespace AzScope.Core.Access;

/// <summary>
/// Microsoft Graph is read the same way as ARM: GET only, to an allow-list of directory reads. Nothing that writes,
/// and nothing that returns secrets (credentials, keys, passwords). Under an object only the directory relationships
/// AzScope reads are allowed, so a user's mail, files or calendar (/users/{id}/messages, /drive) can't be reached.
/// </summary>
public sealed class GraphReadOnlyGuard : DelegatingHandler
{
    private static readonly Regex Allowed = new(
        @"^/(v1\.0|beta)/(users|groups|servicePrincipals|directoryObjects|organization|oauth2PermissionGrants|roleManagement/directory/[A-Za-z]+|identityGovernance/privilegedAccess/group/eligibilityScheduleInstances|identity/conditionalAccess/[A-Za-z]+|policies/[A-Za-z]+|auditLogs/directoryAudits|reports/authenticationMethods/userRegistrationDetails)(/[^/]+)?(/(owners|appRoleAssignedTo|appRoleAssignments|transitiveMembers|members|memberOf|transitiveMemberOf|\$count))?$",
        RegexOptions.IgnoreCase);

    private static readonly Regex Forbidden = new(@"(passwordCredentials|keyCredentials|addPassword|addKey|secrets?|/authentication/)", RegexOptions.IgnoreCase);

    /// <summary>
    /// App registrations carry credential metadata, so only two reads of them are allowed: the list with $select (to
    /// find an app's object id) and an app's owners.
    /// </summary>
    private static readonly Regex Applications = new(@"^/v1\.0/applications(/[0-9a-fA-F-]{36}/owners)?$", RegexOptions.IgnoreCase);

    public static bool IsAllowed(HttpMethod method, Uri uri) =>
        // Forbidden is checked against the path and the unescaped query: a $select or $expand can name credential properties too.
        method == HttpMethod.Get && uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort && uri.UserInfo.Length == 0 && uri.Host.Equals(GraphClient.Endpoint.Host, StringComparison.OrdinalIgnoreCase) && !Forbidden.IsMatch(Uri.UnescapeDataString(uri.PathAndQuery))
        && (Allowed.IsMatch(uri.AbsolutePath)
            || (Applications.IsMatch(uri.AbsolutePath) && Uri.UnescapeDataString(uri.Query).Contains("$select=", StringComparison.OrdinalIgnoreCase)));

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (!IsAllowed(request.Method, request.RequestUri!))
            throw new ReadOnlyViolationException($"Blocked {request.Method} {request.RequestUri!.AbsolutePath}: AzScope only reads the directory.");
        return base.SendAsync(request, ct);
    }
}

/// <summary>Minimal Microsoft Graph client acting as the signed-in user (same credential as ARM).</summary>
public sealed class GraphClient : IDisposable
{
    public static readonly Uri Endpoint = new("https://graph.microsoft.com");
    public const string Scope = "https://graph.microsoft.com/.default";

    private readonly TokenCredential _credential;
    private readonly string? _tenantId;
    private readonly string[] _scopes;
    private readonly HttpClient _http;
    private AccessToken? _token;
    private readonly SemaphoreSlim _lock = new(1, 1);

    /// <summary>The delegated permissions in the Graph token (its scp claim), once a token was issued.</summary>
    public IReadOnlyList<string> GrantedScopes { get; private set; } = [];
    /// <summary>The tenant the Graph token was issued for (its tid claim), once a token was issued.</summary>
    public string? TokenTenantId { get; private set; }
    /// <summary>The signed-in user's object id (the token's oid claim), once a token was issued.</summary>
    public string? SignedInUserId { get; private set; }

    /// <param name="scopes">Delegated Graph permissions to ask for by name (such as RoleEligibilitySchedule.Read.Directory);
    /// null asks for .default, everything the client was granted.</param>
    public GraphClient(TokenCredential credential, string? tenantId = null, HttpMessageHandler? inner = null, IReadOnlyList<string>? scopes = null)
    {
        _credential = credential;
        _tenantId = tenantId;
        _scopes = scopes is { Count: > 0 } ? scopes.Select(x => x.Contains("://", StringComparison.Ordinal) ? x : $"{Endpoint.AbsoluteUri}{x}").ToArray() : [Scope];
        var guard = new GraphReadOnlyGuard { InnerHandler = new RetryHandler { InnerHandler = inner ?? new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) } } };
        _http = new HttpClient(guard) { BaseAddress = Endpoint, Timeout = TimeSpan.FromMinutes(2) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("AzScope/0.1");
    }

    private async Task<string> TokenAsync(CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (_token is { } t && t.ExpiresOn > DateTimeOffset.UtcNow.AddMinutes(5)) return t.Token;
            var token = await _credential.GetTokenAsync(new TokenRequestContext(_scopes, tenantId: _tenantId), ct);
            if (DelegatedCredential.IsAppToken(token.Token))
                throw new InvalidOperationException("The credential returned an application token. AzScope only runs as the signed-in user.");
            GrantedScopes = ScopesFromToken(token.Token);
            TokenTenantId = ClaimFromToken(token.Token, "tid");
            SignedInUserId = ClaimFromToken(token.Token, "oid");
            _token = token;
            return token.Token;
        }
        finally { _lock.Release(); }
    }

    /// <summary>One string claim of a token. Does not validate the token.</summary>
    public static string? ClaimFromToken(string jwt, string claim)
    {
        try
        {
            var parts = jwt.Split('.');
            if (parts.Length < 2) return null;
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)));
            return doc.RootElement.TryGetProperty(claim, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        }
        catch (FormatException) { return null; }
        catch (JsonException) { return null; }
    }

    /// <summary>The scp claim of a token, split into permission names. Does not validate the token.</summary>
    public static List<string> ScopesFromToken(string jwt)
    {
        try
        {
            var parts = jwt.Split('.');
            if (parts.Length < 2) return [];
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)));
            return doc.RootElement.TryGetProperty("scp", out var scp) && scp.ValueKind == JsonValueKind.String
                ? scp.GetString()!.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList() : [];
        }
        catch (FormatException) { return []; }
        catch (JsonException) { return []; }
    }

    /// <summary>GET a collection, following @odata.nextLink.</summary>
    public async Task<List<JsonElement>> GetAllAsync(string pathAndQuery, CancellationToken ct = default) => (await GetPagesAsync(pathAndQuery, int.MaxValue, ct)).Items;

    /// <summary>GET a collection, following @odata.nextLink for at most maxPages pages. More is true when pages were left.</summary>
    public async Task<(List<JsonElement> Items, bool More)> GetPagesAsync(string pathAndQuery, int maxPages, CancellationToken ct = default)
    {
        var items = new List<JsonElement>();
        string? next = pathAndQuery;
        for (var page = 0; next is not null; page++)
        {
            if (page >= maxPages) return (items, true);
            using var req = new HttpRequestMessage(HttpMethod.Get, next);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(ct));
            using var resp = await _http.SendAsync(req, ct);
            var text = await resp.Content.ReadAsStringAsync(ct);
            if (!resp.IsSuccessStatusCode) throw Error(resp.StatusCode, text);
            using var doc = JsonDocument.Parse(text.Length == 0 ? "{}" : text);
            if (doc.RootElement.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.Array)
                foreach (var e in v.EnumerateArray()) items.Add(e.Clone());
            next = doc.RootElement.TryGetProperty("@odata.nextLink", out var n) && n.GetString() is { Length: > 0 } link ? new Uri(link).PathAndQuery : null;
        }
        return (items, false);
    }

    /// <summary>
    /// GET a collection page by page, handing each page to <paramref name="onPage"/> as it arrives; it returns false to stop.
    /// A refusal on the first page throws. Throttling or a server error on a later page stops the paging instead, so the
    /// pages already read are kept: <c>StoppedBy</c> says why. <c>More</c> is true when pages were left.
    /// </summary>
    public async Task<(bool More, ArmException? StoppedBy)> PageAsync(string pathAndQuery, Func<List<JsonElement>, bool> onPage, CancellationToken ct = default)
    {
        string? next = pathAndQuery;
        for (var page = 0; next is not null; page++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, next);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(ct));
            using var resp = await _http.SendAsync(req, ct);
            var text = await resp.Content.ReadAsStringAsync(ct);
            if (!resp.IsSuccessStatusCode)
            {
                var error = Error(resp.StatusCode, text);
                if (page > 0 && (int)resp.StatusCode is 429 or >= 500) return (true, error);
                throw error;
            }
            var items = new List<JsonElement>();
            using var doc = JsonDocument.Parse(text.Length == 0 ? "{}" : text);
            if (doc.RootElement.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.Array)
                foreach (var e in v.EnumerateArray()) items.Add(e.Clone());
            next = doc.RootElement.TryGetProperty("@odata.nextLink", out var n) && n.GetString() is { Length: > 0 } link ? new Uri(link).PathAndQuery : null;
            if (!onPage(items)) return (next is not null, null);
        }
        return (false, null);
    }

    /// <summary>GET one object (not a collection).</summary>
    public async Task<JsonDocument> GetAsync(string pathAndQuery, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, pathAndQuery);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(ct));
        using var resp = await _http.SendAsync(req, ct);
        var text = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode) throw Error(resp.StatusCode, text);
        return JsonDocument.Parse(text.Length == 0 ? "{}" : text);
    }

    private static ArmException Error(HttpStatusCode status, string text)
    {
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
        return new ArmException(status, $"Microsoft Graph {(int)status} {code}: {message}", code);
    }

    public void Dispose()
    {
        _http.Dispose();
        _lock.Dispose();
    }
}

/// <summary>Looks up principals (users, groups, service principals) by object id.</summary>
public interface IDirectoryLookup
{
    Task<DirectoryLookupResult> LookupAsync(IReadOnlyCollection<(string Id, string ArmType)> principals, CancellationToken ct);

    /// <summary>
    /// Everyone inside these groups, nested groups flattened, and who is eligible to join each one through PIM for Groups.
    /// Reads at most <see cref="GraphDirectory.MaxGroups"/> groups, the ones in <paramref name="first"/> (groups holding an
    /// Entra role) before the rest.
    /// </summary>
    Task<GroupMembersResult> MembersAsync(IReadOnlyCollection<string> groupIds, IReadOnlyCollection<string>? first, IProgress<(int Done, int Total)>? progress, CancellationToken ct);
}

public sealed class GroupMembersResult
{
    public List<GroupMember> Members { get; set; } = [];
    /// <summary>The groups whose members were read.</summary>
    public List<string> Read { get; set; } = [];
    public string? Note { get; set; }
    /// <summary>The groups whose PIM for Groups eligible members were read.</summary>
    public List<string> EligibleRead { get; set; } = [];
    /// <summary>Why PIM for Groups eligibility wasn't read (permission, licence, consent), when it wasn't.</summary>
    public string? EligibleNote { get; set; }
    /// <summary>"Microsoft Graph Command Line Tools" when eligibility was read through it, not the main sign-in.</summary>
    public string? EligibleVia { get; set; }
}

public sealed class DirectoryLookupResult
{
    public bool Readable { get; set; }
    public string? Note { get; set; }
    public List<DirectoryPrincipal> Found { get; set; } = [];
}

/// <summary>
/// Reads principals from Microsoft Graph with GET and $filter=id in (…), 15 ids a request (Graph's limit for "in").
/// Users, groups and service principals are read from their own collections so the fields that matter come back:
/// guest or member, enabled or disabled, and for service principals whether it is a managed identity.
/// </summary>
public sealed class GraphDirectory(GraphClient graph) : IDirectoryLookup
{
    public const int BatchSize = 15;

    public static readonly (string Collection, string Select)[] Collections =
    [
        ("users", "id,displayName,userPrincipalName,userType,accountEnabled"),
        ("groups", "id,displayName"),
        ("servicePrincipals", "id,displayName,appId,servicePrincipalType,accountEnabled"),
    ];

    /// <summary>Which Graph collections to look an ARM principalType up in.</summary>
    public static string[] CollectionsFor(string armType) => armType.ToLowerInvariant() switch
    {
        "user" => ["users"],
        "group" => ["groups"],
        "serviceprincipal" => ["servicePrincipals"],
        _ => ["users", "groups", "servicePrincipals"],
    };

    /// <summary>The GET requests that look these ids up, in a fixed order. The offline script makes the same ones.</summary>
    public static List<string> Requests(IReadOnlyCollection<(string Id, string ArmType)> principals)
    {
        var result = new List<string>();
        foreach (var (collection, select) in Collections)
        {
            var ids = principals.Where(p => CollectionsFor(p.ArmType).Contains(collection)).Select(p => p.Id.ToLowerInvariant())
                .Where(id => Guid.TryParse(id, out _)).Distinct().Order(StringComparer.Ordinal).ToList();
            for (var i = 0; i < ids.Count; i += BatchSize)
            {
                var batch = string.Join(",", ids.Skip(i).Take(BatchSize).Select(id => $"'{id}'"));
                result.Add($"/v1.0/{collection}?$filter=id in ({batch})&$select={select}");
            }
        }
        return result;
    }

    /// <summary>
    /// The most groups whose members one scan reads. Each is at least two GETs (its members and its PIM for Groups
    /// eligibility), run <see cref="Concurrency"/> at a time, so even the full count takes a few minutes, not an hour.
    /// Groups holding an Entra role are read first, so the cap only ever leaves out groups with Azure roles alone.
    /// </summary>
    public const int MaxGroups = 500;
    /// <summary>
    /// Groups read at the same time. Microsoft Graph throttles directory reads per app and tenant, and the Azure CLI's app
    /// is shared by everyone in the tenant, so this stays small; a 429 waits for Retry-After (RetryHandler).
    /// </summary>
    public const int Concurrency = 4;
    public const string MemberSelect = "id,displayName,userPrincipalName,userType,accountEnabled,servicePrincipalType";

    /// <summary>The read for one group's members, nested groups included. The offline script makes the same one.</summary>
    public static string MembersPath(string groupId) => $"/v1.0/groups/{groupId.ToLowerInvariant()}/transitiveMembers?$select={MemberSelect}&$top=999";

    /// <summary>
    /// Who can activate a membership of (or ownership of) one group through PIM for Groups. Needs
    /// PrivilegedEligibilitySchedule.Read.AzureADGroup, which the Azure CLI's Graph token doesn't carry (see <see cref="PimAccess"/>).
    /// </summary>
    public static string EligiblePath(string groupId) =>
        $"/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?$filter=groupId eq '{groupId.ToLowerInvariant()}'&$select=id,principalId,groupId,accessId,memberType,endDateTime";

    /// <summary>Read-only permissions that list PIM for Groups eligibility (Microsoft Graph docs). Never ReadWrite.</summary>
    public static readonly string[] EligibleScopes = ["PrivilegedEligibilitySchedule.Read.AzureADGroup"];

    /// <summary>
    /// The groups to read, in the order a live scan and the offline script both use: lowercased, the groups in
    /// <paramref name="first"/> (holding an Entra role) before the rest, each part ordinal.
    /// </summary>
    public static List<string> GroupsToRead(IEnumerable<string> groupIds, IEnumerable<string>? first = null)
    {
        var priority = (first ?? []).Select(g => g.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        return groupIds.Select(g => g.ToLowerInvariant()).Where(g => Guid.TryParse(g, out _)).Distinct()
            .OrderBy(g => priority.Contains(g) ? 0 : 1).ThenBy(g => g, StringComparer.Ordinal).ToList();
    }

    public static string CapNote(int total) =>
        $"Members were read for {MaxGroups} of the {total} groups that hold a role (groups with an Entra role first); the other {total - MaxGroups} show as the group only.";

    public const string EligibleLicenceNote = "PIM for Groups eligibility isn't available in this tenant (it needs Entra ID P2 or Entra ID Governance), so only current group members are counted.";

    public static string EligibleRefusedNote(string message, int read = 0, int total = 0) =>
        $"PIM for Groups eligible members couldn't be read ({message}), so people who can only activate a group membership aren't counted" +
        (read > 0 ? $" for {total - read} of the {total} groups (the first {read} were read)" : "") + ". " +
        "Reading them needs Global Reader (or Privileged Role Administrator) for role-assignable groups.";

    public static string EligibleNoGrantNote =>
        $"PIM for Groups eligible members weren't read: the Azure CLI sign-in can't ask Microsoft Graph for {EligibleScopes[0]}, whatever your role. " +
        $"AzScope reads it through {PimAccess.GraphToolsName} once the tenant has consented to {EligibleScopes[0]} for that app; it never gives that consent itself. " +
        "Until then, people who can only activate a group membership aren't counted.";

    /// <summary>One member from a transitiveMembers page: users and service principals only (nested groups are already flattened, devices and contacts can't sign in).</summary>
    public static GroupMember? ParseMember(JsonElement o, string groupId)
    {
        string? S(string name) => o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        bool? B(string name) => o.TryGetProperty(name, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : null;
        var type = (S("@odata.type") ?? "").ToLowerInvariant();
        var m = new GroupMember { GroupId = groupId.ToLowerInvariant(), Id = S("id") ?? "", DisplayName = S("displayName") ?? "", Enabled = B("accountEnabled") };
        if (m.Id.Length == 0) return null;
        switch (type)
        {
            case "#microsoft.graph.user":
                m.Kind = PrincipalKind.User;
                m.UserPrincipalName = S("userPrincipalName");
                m.Guest = string.Equals(S("userType"), "Guest", StringComparison.OrdinalIgnoreCase) || (m.UserPrincipalName?.Contains("#EXT#", StringComparison.OrdinalIgnoreCase) ?? false);
                return m;
            case "#microsoft.graph.serviceprincipal":
                m.Kind = string.Equals(S("servicePrincipalType"), "ManagedIdentity", StringComparison.OrdinalIgnoreCase) ? PrincipalKind.ManagedIdentity : PrincipalKind.ServicePrincipal;
                return m;
            default:
                return null;
        }
    }

    /// <summary>One PIM for Groups eligibility: who can activate membership, and until when. Ownership isn't membership, so it's left out.</summary>
    public static (string PrincipalId, DateTimeOffset? Until)? ParseEligible(JsonElement o)
    {
        string? S(string name) => o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        if (!string.Equals(S("accessId"), "member", StringComparison.OrdinalIgnoreCase)) return null;
        var id = (S("principalId") ?? "").ToLowerInvariant();
        if (!Guid.TryParse(id, out _)) return null;
        DateTimeOffset? until = DateTimeOffset.TryParse(S("endDateTime"), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null;
        return (id, until);
    }

    /// <summary>The distinct principals that are eligible for any of these groups, in first-seen order (for the lookup).</summary>
    public static List<(string Id, string ArmType)> EligiblePrincipals(IEnumerable<(string Group, List<(string PrincipalId, DateTimeOffset? Until)> Eligible)> groups) =>
        groups.SelectMany(g => g.Eligible.Select(e => (Id: e.PrincipalId, ArmType: ""))).DistinctBy(p => p.Id).ToList();

    /// <summary>
    /// Adds each group's eligible members after its current ones: a user or app is eligible itself; a group that is eligible
    /// makes everyone inside it eligible. Someone who is a member already (eligible and activated now) stays a member.
    /// Shared by a live read and an import so they give the same list.
    /// </summary>
    public static void AddEligible(GroupMembersResult result, string group, List<(string PrincipalId, DateTimeOffset? Until)> eligible,
        IReadOnlyDictionary<string, DirectoryPrincipal> principals, Func<string, List<GroupMember>?> nestedMembers)
    {
        var seen = result.Members.Where(m => m.GroupId == group).Select(m => m.Id.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        foreach (var (id, until) in eligible)
        {
            if (!principals.TryGetValue(id, out var p)) continue;   // deleted, or the lookup was refused
            if (p.Kind == PrincipalKind.Group)
            {
                foreach (var n in nestedMembers(id) ?? [])
                    if (seen.Add(n.Id.ToLowerInvariant()))
                        result.Members.Add(new GroupMember
                        {
                            GroupId = group, Id = n.Id, DisplayName = n.DisplayName, UserPrincipalName = n.UserPrincipalName, Kind = n.Kind, Guest = n.Guest,
                            Enabled = n.Enabled, Eligible = true, EligibleUntil = until, Through = p.DisplayName.Length > 0 ? p.DisplayName : p.Id,
                        });
                continue;
            }
            if (seen.Add(id))
                result.Members.Add(new GroupMember
                {
                    GroupId = group, Id = p.Id, DisplayName = p.DisplayName, UserPrincipalName = p.UserPrincipalName, Kind = p.Kind, Guest = p.Guest,
                    Enabled = p.Enabled, Eligible = true, EligibleUntil = until,
                });
        }
    }

    /// <summary>Eligible principals that are groups whose members weren't read with the role-holding groups: read once each, ordinal.</summary>
    public static List<string> NestedToRead(IEnumerable<DirectoryPrincipal> eligiblePrincipals, IEnumerable<string> alreadyRead)
    {
        var read = alreadyRead.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return eligiblePrincipals.Where(p => p.Kind == PrincipalKind.Group).Select(p => p.Id.ToLowerInvariant()).Where(g => !read.Contains(g)).Distinct().Order(StringComparer.Ordinal).ToList();
    }

    /// <summary>Microsoft Graph Command Line Tools for the PIM for Groups read, when the Azure CLI sign-in is refused it (see <see cref="PimAccess"/>).</summary>
    public Func<IReadOnlyList<string>, GraphClient>? PimClient { get; init; }

    /// <summary>
    /// Runs <paramref name="read"/> for each item, <see cref="Concurrency"/> at a time. A failure stops the rest; the
    /// results kept are those before the first failure in list order, so the outcome is the same as reading one at a time.
    /// </summary>
    private static async Task<(T?[] Results, int Stop, ArmException? Error)> ReadAllAsync<T>(IReadOnlyList<string> items, Func<string, CancellationToken, Task<T>> read,
        IProgress<(int Done, int Total)>? progress, int doneBefore, int total, CancellationToken ct) where T : class
    {
        var results = new T?[items.Count];
        var stop = items.Count;
        ArmException? error = null;
        var done = doneBefore;
        var gate = new object();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            await System.Threading.Tasks.Parallel.ForEachAsync(Enumerable.Range(0, items.Count), new ParallelOptions { MaxDegreeOfParallelism = Concurrency, CancellationToken = cts.Token }, async (i, t) =>
            {
                lock (gate) if (i > stop) return;
                try { results[i] = await read(items[i], t); }
                catch (ArmException ex)
                {
                    lock (gate) if (i < stop) { stop = i; error = ex; }
                    return;
                }
                progress?.Report((Interlocked.Increment(ref done), total));
            });
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
        for (var i = stop; i < results.Length; i++) results[i] = null;
        return (results, stop, error);
    }

    public async Task<GroupMembersResult> MembersAsync(IReadOnlyCollection<string> groupIds, IReadOnlyCollection<string>? first, IProgress<(int Done, int Total)>? progress, CancellationToken ct)
    {
        var result = new GroupMembersResult();
        var all = GroupsToRead(groupIds, first);
        var groups = all.Take(MaxGroups).ToList();
        var total = groups.Count * 2;

        // 1. Current members, nested groups flattened. A deleted group (404) is skipped; any other refusal stops here.
        var (members, stop, error) = await ReadAllAsync(groups, async (g, t) =>
        {
            try { return (await graph.GetAllAsync(MembersPath(g), t)).Select(o => ParseMember(o, g)).OfType<GroupMember>().ToList(); }
            catch (ArmException ex) when (ex.Status == HttpStatusCode.NotFound) { return Deleted; }   // deleted since the role lookup
        }, progress, 0, total, ct);
        for (var i = 0; i < stop; i++)
        {
            if (ReferenceEquals(members[i], Deleted)) continue;
            result.Members.AddRange(members[i]!);
            result.Read.Add(groups[i]);
        }
        if (error is not null)
        {
            result.Note = error.Status is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized
                ? $"Your sign-in can't read group members ({error.Message}), so a role given to a group shows as the group only."
                : $"Group members couldn't be read: {error.Message}";
            return result;
        }
        if (all.Count > MaxGroups) result.Note = CapNote(all.Count);

        // 2. PIM for Groups: who can activate a membership. Off the main sign-in when it can, else Graph Command Line Tools where already consented.
        await ReadEligibleAsync(result, [.. result.Read], progress, groups.Count, total, ct);
        return result;
    }

    private static readonly List<GroupMember> Deleted = [];

    private async Task ReadEligibleAsync(GroupMembersResult result, List<string> groups, IProgress<(int Done, int Total)>? progress, int doneBefore, int total, CancellationToken ct)
    {
        if (groups.Count == 0) return;
        GraphClient? extra = null;
        try
        {
            var reader = graph;
            async Task<List<(string, DateTimeOffset?)>> Read(GraphClient c, string g, CancellationToken t)
            {
                try { return (await c.GetAllAsync(EligiblePath(g), t)).Select(ParseEligible).Where(x => x is not null).Select(x => x!.Value).ToList(); }
                catch (ArmException ex) when (ex.Status == HttpStatusCode.NotFound) { return []; }   // deleted since the role lookup
            }

            // The first group decides which sign-in reads them all.
            List<(string, DateTimeOffset?)>? head = null;
            ArmException? refused = null;
            try { head = await Read(graph, groups[0], ct); }
            catch (ArmException ex) { refused = ex; }
            if (head is null && PimAccess.IsRefusal(refused!) && !EntraDiscovery.Licence.IsMatch(refused!.Message))
            {
                if (PimClient is null) { result.EligibleNote = EligibleNoGrantNote; return; }
                try
                {
                    var granted = await PimAccess.GrantedScopesAsync(graph, graph.SignedInUserId, ct);
                    if (EligibleScopes.FirstOrDefault(granted.Contains) is not { } scope) { result.EligibleNote = EligibleNoGrantNote; return; }
                    extra = PimClient([scope]);
                    head = await Read(extra, groups[0], ct);
                    reader = extra;
                    result.EligibleVia = PimAccess.GraphToolsName;
                }
                catch (ArmException ex) { refused = ex; }
                catch (Exception ex) when (ex is Azure.Identity.AuthenticationFailedException or Azure.Identity.CredentialUnavailableException)
                {
                    result.EligibleNote = $"The sign-in for {PimAccess.GraphToolsName} didn't complete ({Auth.DelegatedCredential.CleanMessage(ex.Message)}), so PIM for Groups eligible members weren't read.";
                    return;
                }
            }
            if (head is null)
            {
                result.EligibleNote = EntraDiscovery.Licence.IsMatch(refused!.Message) ? EligibleLicenceNote : EligibleRefusedNote(refused.Message);
                return;
            }
            progress?.Report((doneBefore + 1, total));
            var rest = groups.Skip(1).ToList();
            var (lists, stop, error) = await ReadAllAsync(rest, async (g, t) => await Read(reader, g, t), progress, doneBefore + 1, total, ct);
            var eligible = new List<(string Group, List<(string PrincipalId, DateTimeOffset? Until)> Eligible)> { (groups[0], head) };
            for (var i = 0; i < stop; i++) eligible.Add((rest[i], lists[i]!));
            if (error is not null) result.EligibleNote = EligibleRefusedNote(error.Message, stop + 1, groups.Count);

            // Who they are (GET by id, as for role holders), and for an eligible group, who is inside it.
            var wanted = EligiblePrincipals(eligible);
            var found = wanted.Count == 0 ? new DirectoryLookupResult { Readable = true } : await LookupAsync(wanted, ct);
            if (!found.Readable)
            {
                result.EligibleNote ??= $"PIM for Groups eligible members were read, but not who they are ({found.Note}), so they aren't counted.";
                return;
            }
            var principals = found.Found.Where(p => p.Id.Length > 0).DistinctBy(p => p.Id.ToLowerInvariant()).ToDictionary(p => p.Id.ToLowerInvariant(), StringComparer.Ordinal);
            // A group read above already has its members; the others are read once each.
            var nestedById = new Dictionary<string, List<GroupMember>>(StringComparer.Ordinal);
            foreach (var g in principals.Values.Where(p => p.Kind == PrincipalKind.Group).Select(p => p.Id.ToLowerInvariant()))
                if (result.Read.Contains(g)) nestedById[g] = result.Members.Where(m => m.GroupId == g).ToList();
            var nestedIds = NestedToRead(principals.Values, result.Read);
            var (nested, nestedStop, _) = await ReadAllAsync(nestedIds, async (g, t) =>
            {
                try { return (await graph.GetAllAsync(MembersPath(g), t)).Select(o => ParseMember(o, g)).OfType<GroupMember>().ToList(); }
                catch (ArmException ex) when (ex.Status == HttpStatusCode.NotFound) { return new List<GroupMember>(); }
            }, null, 0, 0, ct);
            for (var i = 0; i < nestedStop; i++) nestedById[nestedIds[i]] = nested[i]!;
            foreach (var (g, list) in eligible)
            {
                AddEligible(result, g, list, principals, id => nestedById.GetValueOrDefault(id));
                result.EligibleRead.Add(g);
            }
        }
        finally { extra?.Dispose(); }
    }

    public async Task<DirectoryLookupResult> LookupAsync(IReadOnlyCollection<(string Id, string ArmType)> principals, CancellationToken ct)
    {
        var result = new DirectoryLookupResult { Readable = true };
        foreach (var path in Requests(principals))
        {
            try
            {
                foreach (var o in await graph.GetAllAsync(path, ct))
                    result.Found.Add(Parse(o, path.Split('?')[0].Split('/')[^1]));
            }
            catch (ArmException ex)
            {
                result.Readable = false;
                result.Note = ex.Status is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized
                    ? $"Your sign-in can't read the directory ({ex.Message}). Principal names show as ids, and deleted principals can't be told apart."
                    : $"The directory couldn't be read: {ex.Message}";
                break;
            }
        }
        return result;
    }

    /// <summary>One Graph object from the users, groups or servicePrincipals collection.</summary>
    public static DirectoryPrincipal Parse(JsonElement o, string collection)
    {
        string? S(string name) => o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        bool? B(string name) => o.TryGetProperty(name, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : null;
        var p = new DirectoryPrincipal { Id = S("id") ?? "", DisplayName = S("displayName") ?? "", Found = true };
        switch (collection.ToLowerInvariant())
        {
            case "users":
                p.Kind = PrincipalKind.User;
                p.UserPrincipalName = S("userPrincipalName");
                p.Guest = string.Equals(S("userType"), "Guest", StringComparison.OrdinalIgnoreCase) || (p.UserPrincipalName?.Contains("#EXT#", StringComparison.OrdinalIgnoreCase) ?? false);
                p.Enabled = B("accountEnabled");
                break;
            case "groups":
                p.Kind = PrincipalKind.Group;
                break;
            default:
                p.Kind = string.Equals(S("servicePrincipalType"), "ManagedIdentity", StringComparison.OrdinalIgnoreCase) ? PrincipalKind.ManagedIdentity : PrincipalKind.ServicePrincipal;
                p.AppId = S("appId");
                p.Enabled = B("accountEnabled");
                break;
        }
        return p;
    }
}

/// <summary>Answers lookups from directory objects an offline collection recorded. Never connects anywhere.</summary>
public sealed class RecordedDirectory(IEnumerable<DirectoryPrincipal> objects, bool readable, string? note, IReadOnlyCollection<RecordedCall>? memberCalls = null,
    IReadOnlyCollection<RecordedCall>? eligibleCalls = null) : IDirectoryLookup
{
    private readonly List<DirectoryPrincipal> _objects = objects.ToList();

    private static readonly Regex EligibleGroup = new(@"groupId eq '([0-9a-fA-F-]{36})'", RegexOptions.IgnoreCase);

    /// <summary>The group a recorded PIM for Groups eligibility read was for.</summary>
    public static string? EligibleGroupOf(RecordedCall c) => EligibleGroup.Match(Uri.UnescapeDataString(c.Path)) is { Success: true } m ? m.Groups[1].Value.ToLowerInvariant() : null;

    private static List<GroupMember>? Members(ILookup<string, RecordedCall> calls, string g, out int status)
    {
        var pages = calls[Uri.UnescapeDataString(GraphDirectory.MembersPath(g)).Split('?')[0]].ToList();
        status = pages.Count == 0 ? 0 : pages.FirstOrDefault(c => c.Status != 200)?.Status ?? 200;
        if (pages.Count == 0 || status is not (200 or 404)) return null;
        var list = new List<GroupMember>();
        if (status == 404) return list;
        foreach (var c in pages)
        {
            using var doc = JsonDocument.Parse(c.Body);
            if (doc.RootElement.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.Array)
                foreach (var o in v.EnumerateArray())
                    if (GraphDirectory.ParseMember(o, g) is { } m) list.Add(m);
        }
        return list;
    }

    /// <summary>Answers from the transitiveMembers and PIM for Groups reads the script recorded, in the same order and with the same limit as a live scan.</summary>
    public Task<GroupMembersResult> MembersAsync(IReadOnlyCollection<string> groupIds, IReadOnlyCollection<string>? first, IProgress<(int Done, int Total)>? progress, CancellationToken ct)
    {
        var result = new GroupMembersResult();
        var all = GraphDirectory.GroupsToRead(groupIds, first);
        var groups = all.Take(GraphDirectory.MaxGroups).ToList();
        var calls = (memberCalls ?? []).ToLookup(c => Uri.UnescapeDataString(c.Path).Split('?')[0], StringComparer.OrdinalIgnoreCase);
        foreach (var g in groups)
        {
            var list = Members(calls, g, out var status);
            if (status == 0)
            {
                result.Note ??= memberCalls is { Count: > 0 } ? "Some groups' members weren't in the collection." : "The collection didn't read group members. A script from this version of AzScope collects them.";
                continue;
            }
            if (list is null)
            {
                result.Note = $"Group members couldn't be read when the collection ran (status {status}), so a role given to a group shows as the group only.";
                return Task.FromResult(result);
            }
            if (status == 404) continue;   // deleted since the role lookup
            result.Members.AddRange(list);
            result.Read.Add(g);
        }
        if (all.Count > GraphDirectory.MaxGroups) result.Note = GraphDirectory.CapNote(all.Count);
        Eligible(result, [.. result.Read], calls);
        return Task.FromResult(result);
    }

    private void Eligible(GroupMembersResult result, List<string> groups, ILookup<string, RecordedCall> memberCalls)
    {
        if (groups.Count == 0) return;
        var byGroup = (eligibleCalls ?? []).Where(c => EligibleGroupOf(c) is not null).ToLookup(c => EligibleGroupOf(c)!, StringComparer.Ordinal);
        var eligible = new List<(string Group, List<(string PrincipalId, DateTimeOffset? Until)> Eligible)>();
        for (var i = 0; i < groups.Count; i++)
        {
            var calls = byGroup[groups[i]].ToList();
            if (calls.Count == 0)
            {
                if (i == 0 && eligibleCalls is not { Count: > 0 }) result.EligibleNote = "The collection didn't read PIM for Groups eligibility. A script from this version of AzScope collects it.";
                break;
            }
            // The Azure CLI's answer first; when it was refused, the script asked Graph Command Line Tools, recorded after it.
            var ok = calls.SkipWhile(c => c.Status != 200).ToList();
            if (ok.Count == 0 || ok.Any(c => c.Status is not 200))
            {
                var bad = calls.Last(c => c.Status != 200);
                if (bad.Status == 404) { eligible.Add((groups[i], [])); continue; }
                var message = ErrorMessage(bad.Body) ?? $"status {bad.Status}";
                result.EligibleNote = EntraDiscovery.Licence.IsMatch(message) ? GraphDirectory.EligibleLicenceNote
                    : i == 0 && bad.Status is 401 or 403 && calls.Count == 1 ? GraphDirectory.EligibleNoGrantNote
                    : GraphDirectory.EligibleRefusedNote(message, i, groups.Count);
                break;
            }
            if (i == 0 && calls[0].Status != 200) result.EligibleVia = PimAccess.GraphToolsName;
            var list = new List<(string, DateTimeOffset?)>();
            foreach (var c in ok)
            {
                using var doc = JsonDocument.Parse(c.Body);
                if (doc.RootElement.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.Array)
                    foreach (var o in v.EnumerateArray())
                        if (GraphDirectory.ParseEligible(o) is { } x) list.Add(x);
            }
            eligible.Add((groups[i], list));
        }
        var wanted = GraphDirectory.EligiblePrincipals(eligible).Select(p => p.Id).ToHashSet(StringComparer.Ordinal);
        var principals = _objects.Where(o => wanted.Contains(o.Id.ToLowerInvariant())).DistinctBy(o => o.Id.ToLowerInvariant()).ToDictionary(o => o.Id.ToLowerInvariant(), StringComparer.Ordinal);
        var nested = principals.Values.Where(p => p.Kind == PrincipalKind.Group).Select(p => p.Id.ToLowerInvariant()).Distinct()
            .ToDictionary(g => g, g => result.Read.Contains(g) ? result.Members.Where(m => m.GroupId == g).ToList() : Members(memberCalls, g, out _), StringComparer.Ordinal);
        foreach (var (g, list) in eligible)
        {
            GraphDirectory.AddEligible(result, g, list, principals, id => nested.GetValueOrDefault(id));
            result.EligibleRead.Add(g);
        }
    }

    private static string? ErrorMessage(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.TryGetProperty("error", out var e) && e.TryGetProperty("message", out var m) ? m.GetString() : null;
        }
        catch (JsonException) { return null; }
    }

    public Task<DirectoryLookupResult> LookupAsync(IReadOnlyCollection<(string Id, string ArmType)> principals, CancellationToken ct)
    {
        var wanted = principals.Select(p => p.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return Task.FromResult(new DirectoryLookupResult
        {
            Readable = readable, Note = note,
            Found = _objects.Where(o => wanted.Contains(o.Id)).DistinctBy(o => o.Id.ToLowerInvariant()).ToList(),
        });
    }
}
