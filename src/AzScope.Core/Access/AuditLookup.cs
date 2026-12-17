using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using AzScope.Core.Discovery;

namespace AzScope.Core.Access;

/// <summary>Where a person's audit log is read from: Microsoft Graph (30 days with Entra ID P1) or a Log Analytics / Sentinel workspace.</summary>
public enum AuditSource { Graph, Workspace }

/// <summary>Counts one person's audit entries as they arrive, page by page or as a workspace's summary rows.</summary>
public sealed class ActivityTally(string principalId)
{
    private readonly Dictionary<(string, string), ActivityCount> _counts = [];
    private DateTimeOffset? _oldest;

    /// <summary>Entries read so far, any result.</summary>
    public int Entries { get; private set; }

    /// <summary>Microsoft Graph directoryAudits items.</summary>
    public void AddGraph(IEnumerable<JsonElement> items)
    {
        foreach (var e in items)
        {
            var at = EntraDiscovery.Date(e, "activityDateTime");
            var activity = EntraDiscovery.Str(e, "activityDisplayName") ?? "";
            // A bulk job is named by what it did, read from its details.
            if (BulkJobs.IsJob(activity))
                activity = BulkJobs.Name(activity, e.TryGetProperty("additionalDetails", out var ad) ? ad : null, e.TryGetProperty("targetResources", out var tr) ? tr : null);
            Add(EntraDiscovery.Str(e, "category") ?? "", activity, EntraDiscovery.Str(e, "result") ?? "",
                EntraDiscovery.Str(e, "loggedByService") ?? "", 1, at, at, OnlySelf(e));
        }
    }

    /// <summary>
    /// Whether a Graph audit entry isn't an action on anyone or anything else: an Authentication entry (their own sign-in
    /// steps), or one with no real target other than themselves. A target with no id or the all-zeros id (as
    /// "Validate user authentication" has) isn't a real target. An entry without its targets (an older collection
    /// zip) is kept. The collection script works this out before it strips the entry, and writes it as "onlySelf".
    /// </summary>
    public static bool OnlySelf(JsonElement e)
    {
        if (e.TryGetProperty("onlySelf", out var flag) && flag.ValueKind == JsonValueKind.True) return true;
        if (string.Equals(EntraDiscovery.Str(e, "category"), "Authentication", StringComparison.OrdinalIgnoreCase)) return true;
        // A bulk job acts on the people or groups in its file, which aren't listed as targets.
        if (BulkJobs.IsJob(EntraDiscovery.Str(e, "activityDisplayName") ?? "")) return false;
        if (!e.TryGetProperty("targetResources", out var tr) || tr.ValueKind != JsonValueKind.Array) return false;
        var who = e.TryGetProperty("initiatedBy", out var ib) && ib.ValueKind == JsonValueKind.Object && ib.TryGetProperty("user", out var u)
                  && u.ValueKind == JsonValueKind.Object ? EntraDiscovery.Str(u, "id") : null;
        return !tr.EnumerateArray().Any(t => t.ValueKind == JsonValueKind.Object && IsRealTarget(EntraDiscovery.Str(t, "id"))
                                             && !string.Equals(EntraDiscovery.Str(t, "id"), who, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>A target id that names something: not empty and not the all-zeros id.</summary>
    public static bool IsRealTarget(string? id) =>
        !string.IsNullOrWhiteSpace(id) && !(Guid.TryParse(id, out var g) && g == Guid.Empty);

    /// <summary>
    /// <paramref name="count"/> entries of one kind. Only successful admin changes to someone or something else are
    /// counted as changes (not PIM activations, self-service or their own sign-in steps: <paramref name="onlySelf"/>);
    /// every entry counts towards how far back the log goes.
    /// </summary>
    public void Add(string category, string activity, string result, string service, int count, DateTimeOffset? last, DateTimeOffset? oldest, bool onlySelf = false)
    {
        Entries += count;
        if (oldest is { } o && (_oldest is null || o < _oldest)) _oldest = o;
        if (onlySelf) return;
        if (!string.Equals(result, "success", StringComparison.OrdinalIgnoreCase)) return;
        if (activity.Length == 0 || !EntraDiscovery.IsAdminChange(activity, service)) return;
        if (!_counts.TryGetValue((category, activity), out var c)) _counts[(category, activity)] = c = new ActivityCount { Category = category, Activity = activity };
        c.Count += count;
        if (last is { } d && (c.Last is null || d > c.Last)) c.Last = d;
    }

    public PrincipalActivity ToActivity(bool truncated)
    {
        // One entry per activity, even when Microsoft logs it under two categories.
        var list = EntraLeastPrivilege.Merged(_counts.Values.Select(c => new ActivityCount { Category = c.Category, Activity = c.Activity, Count = c.Count, Last = c.Last }));
        return new PrincipalActivity
        {
            PrincipalId = principalId, Truncated = truncated, OldestEntry = _oldest, Activities = list, Changes = list.Sum(c => c.Count), Entries = Entries,
            LastChange = list.Select(c => c.Last).Where(d => d is not null).DefaultIfEmpty(null).Max(),
        };
    }
}

/// <summary>How an on-demand read reports progress and stops.</summary>
public sealed class AuditReadOptions
{
    /// <summary>What has been read so far, after each page, so the panel can fill in as it goes.</summary>
    public IProgress<PrincipalActivity>? Progress { get; init; }
    /// <summary>True when the person pressed Stop: what was read is kept, marked as a lower bound.</summary>
    public Func<bool>? Stop { get; init; }
    public int MaxEntries { get; init; } = AuditLookup.MaxEntries;
}

/// <summary>
/// The least-privilege review on demand: reads one person's directory audit log when they're selected, instead of every
/// role holder's up front. From Microsoft Graph (GET, every page of the window) or, when chosen, one read-only KQL query
/// against a Log Analytics / Sentinel workspace's AuditLogs table. Nothing is written anywhere.
/// </summary>
public static class AuditLookup
{
    /// <summary>
    /// A ceiling per person. Sync and automation accounts can log hundreds of thousands of changes; past this the role
    /// suggestion doesn't change, and the read is marked as a lower bound.
    /// </summary>
    public const int MaxEntries = 50_000;
    /// <summary>How far back a workspace read goes (Sentinel keeps 90 days by default), capped at the workspace's retention.</summary>
    public const int WorkspaceDays = 90;

    /// <summary>Their log hasn't been read from this source yet.</summary>
    public static bool Needed(AccessReport r, string principalId, AuditSource source = AuditSource.Graph)
    {
        if (principalId.Length == 0 || r.Entra is not { RolesRead: true } e) return false;
        if (source == AuditSource.Graph && e.AuditRead == false) return false;   // refused: the note says why
        var read = e.Activity.LastOrDefault(a => a.PrincipalId.Equals(principalId, StringComparison.OrdinalIgnoreCase));
        return read is null || read.FromGraph != (source == AuditSource.Graph);
    }

    /// <summary>
    /// Reads one person's log from Microsoft Graph for the report's window (or the last 30 days from midnight UTC when none
    /// is set yet), following every page up to <see cref="MaxEntries"/>, and records it. Returns null when it was read to
    /// the end, or a sentence saying why it stopped early or couldn't be read. A refusal before anyone was read (a missing
    /// permission or licence) turns the review off with a note, as a full read would.
    /// </summary>
    public static async Task<string?> ReadAsync(GraphClient graph, AccessReport r, string principalId, DateTimeOffset now, AuditReadOptions? options = null, CancellationToken ct = default)
    {
        if (r.Entra is not { } e) return "No Entra roles were read.";
        var o = options ?? new AuditReadOptions();
        var days = e.AuditDays > 0 ? e.AuditDays : EntraDiscovery.DefaultAuditDays;
        var since = e.AuditSince ?? EntraDiscovery.DefaultAuditSince(now, days);
        var id = principalId.ToLowerInvariant();
        var tally = new ActivityTally(id);
        string? stopped = null;
        bool more;
        try
        {
            (more, var stoppedBy) = await graph.PageAsync(EntraDiscovery.AuditPath(id, since), items =>
            {
                tally.AddGraph(items);
                o.Progress?.Report(Stamp(tally.ToActivity(true), PrincipalActivity.GraphSource, since, days, null));
                if (tally.Entries >= o.MaxEntries) { stopped = $"Stopped at {o.MaxEntries:N0} entries, the most read for one person, so the counts are a lower bound."; return false; }
                if (o.Stop?.Invoke() == true) { stopped = $"Stopped after {tally.Entries:N0} entries, as you asked, so the counts are a lower bound."; return false; }
                return true;
            }, ct);
            if (stoppedBy is not null)
                stopped = stoppedBy.Status == HttpStatusCode.TooManyRequests
                    ? $"Microsoft Graph throttled the read after {tally.Entries:N0} entries, so the counts are a lower bound. Select them again later to read it all."
                    : $"Microsoft Graph stopped answering after {tally.Entries:N0} entries ({stoppedBy.Message}), so the counts are a lower bound.";
        }
        catch (ArmException ex)
        {
            if (e.Activity.Count > 0) return EntraDiscovery.AuditRefusedNote(ex).Replace(" The least-privilege review isn't shown.", "", StringComparison.Ordinal);
            e.AuditRead = false;
            e.AuditNote = EntraDiscovery.AuditRefusedNote(ex);
            r.Findings = AccessAnalyzer.Analyze(r);
            return e.AuditNote;
        }
        e.AuditSince = since;
        e.AuditDays = days;
        Record(r, Stamp(tally.ToActivity(more || stopped is not null), PrincipalActivity.GraphSource, since, days, stopped));
        return stopped;
    }

    /// <summary>
    /// Reads one person's log from a Log Analytics / Sentinel workspace: one KQL query that counts their AuditLogs entries
    /// for the last <see cref="WorkspaceDays"/> days (or the workspace's retention, if shorter). Returns null when read, or
    /// why it couldn't be. A refusal here doesn't turn the review off: Graph is still there to switch back to.
    /// </summary>
    public static async Task<string?> ReadAsync(LogAnalyticsClient la, LogAnalyticsWorkspace workspace, AccessReport r, string principalId, DateTimeOffset now, CancellationToken ct = default)
    {
        if (r.Entra is null) return "No Entra roles were read.";
        if (!Guid.TryParse(principalId, out _)) return "Only a person with an object id can be looked up.";
        var days = Math.Min(WorkspaceDays, workspace.RetentionDays > 0 ? workspace.RetentionDays : WorkspaceDays);
        var since = EntraDiscovery.DefaultAuditSince(now, days);
        var id = principalId.ToLowerInvariant();
        LogAnalyticsResult result;
        try { result = await la.QueryAsync(workspace.CustomerId, Kql(id, since), since, now, ct); }
        catch (ArmException ex) { return WorkspaceNote(workspace, ex); }
        var tally = new ActivityTally(id);
        foreach (var row in result.Rows)
            tally.Add(S(row, "Category"), WorkspaceActivity(S(row, "OperationName"), S(row, "Detail")), S(row, "Result"), S(row, "LoggedByService"),
                row.TryGetValue("Entries", out var n) && n.ValueKind == JsonValueKind.Number ? (int)Math.Min(int.MaxValue, n.GetInt64()) : 0, D(row, "Last"), D(row, "Oldest"),
                row.TryGetValue("OnlySelf", out var self) && self.ValueKind == JsonValueKind.True);
        // A 200 can still carry an error (PartialError): some of the data wasn't returned, so what was read is a lower
        // bound. It is recorded as a truncated read, which keeps the evidence but suggests no smaller role.
        var stopped = result.PartialError is { } partial
            ? $"The workspace {workspace.Name} returned only part of the results ({partial}), so the counts are a lower bound."
            : null;
        Record(r, Stamp(tally.ToActivity(stopped is not null), $"Log Analytics: {workspace.Name}", since, days, stopped));
        return stopped;
    }

    /// <summary>The KQL a workspace read runs. Read-only by nature; the id is a validated GUID, so nothing can be injected.</summary>
    public static string Kql(string principalId, DateTimeOffset since)
    {
        if (!Guid.TryParse(principalId, out var g)) throw new ArgumentException("Not an object id.", nameof(principalId));
        return "AuditLogs\n" +
               $"| where TimeGenerated >= datetime({since.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)})\n" +
               $"| where tostring(InitiatedBy.user.id) =~ '{g:D}'\n" +
               // A bulk job's details say what kind it was; other rows keep Detail empty so they still summarise to one row each.
               "| extend Detail = iff(OperationName contains \"bulk job\" or OperationName contains \"bulkjob\" or OperationName contains \"(bulk)\", strcat(tostring(AdditionalDetails), \"\\n\", tostring(TargetResources)), \"\")\n" +
               // Only actions on someone or something else count: their own sign-in steps, or an entry with no real target
               // other than themselves (no id, or the all-zeros id as "Validate user authentication" has), don't. A bulk job
               // (Detail set) acts on the people or groups in its file, which aren't listed as targets.
               "| extend TargetIds = extract_all(@'\"id\":\"([0-9a-f-]{36})\"', tolower(tostring(TargetResources)))\n" +
               $"| extend OnlySelf = Category =~ \"Authentication\" or (Detail == \"\" and array_length(set_difference(TargetIds, dynamic(['{g:D}', '{Guid.Empty:D}']))) == 0)\n" +
               "| summarize Entries = count(), Last = max(TimeGenerated), Oldest = min(TimeGenerated) by Category, OperationName, Result, LoggedByService, Detail, OnlySelf";
    }

    /// <summary>A workspace row's activity: a bulk job is named by the kind read from its AdditionalDetails and TargetResources.</summary>
    internal static string WorkspaceActivity(string operation, string detail)
    {
        if (!BulkJobs.IsJob(operation)) return operation;
        var parts = detail.Split('\n', 2);
        return BulkJobs.Name(operation, Json(parts[0]), parts.Length > 1 ? Json(parts[1]) : null);

        static JsonElement? Json(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return null;
            try { using var d = JsonDocument.Parse(text); return d.RootElement.Clone(); }
            catch (JsonException) { return null; }
        }
    }

    public static string WorkspaceNote(LogAnalyticsWorkspace w, ArmException ex) => ex.Status is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized
        ? $"Your sign-in can't query the workspace {w.Name}: it needs Log Analytics Reader or Microsoft Sentinel Reader on it. {ex.Message}"
        : ex.Message.Contains("AuditLogs", StringComparison.OrdinalIgnoreCase) && ex.Message.Contains("resolve", StringComparison.OrdinalIgnoreCase)
            ? $"The workspace {w.Name} has no AuditLogs table: Entra ID's diagnostic settings don't send audit logs to it."
            : $"The workspace {w.Name} couldn't be queried: {ex.Message}";

    private static PrincipalActivity Stamp(PrincipalActivity a, string source, DateTimeOffset since, int days, string? stopped)
    {
        a.Source = source; a.Since = since; a.Days = days; a.Stopped = stopped;
        return a;
    }

    /// <summary>Lists are replaced, never changed in place, so a view being built from the old ones stays valid.</summary>
    private static void Record(AccessReport r, PrincipalActivity activity)
    {
        var e = r.Entra!;
        e.Activity = [.. e.Activity.Where(a => !a.PrincipalId.Equals(activity.PrincipalId, StringComparison.OrdinalIgnoreCase)), activity];
        e.AuditRead = true;
        e.AuditNote = null;
        r.Findings = AccessAnalyzer.Analyze(r);
    }

    private static string S(Dictionary<string, JsonElement> row, string name) => row.TryGetValue(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
    private static DateTimeOffset? D(Dictionary<string, JsonElement> row, string name) =>
        row.TryGetValue(name, out var v) && v.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(v.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null;
}

/// <summary>A Log Analytics workspace (Sentinel sits on one). CustomerId is the workspace id the query API takes.</summary>
public sealed record LogAnalyticsWorkspace(string Id, string Name, string CustomerId, string SubscriptionId, int RetentionDays,
    string SubscriptionName = "", string TenantId = "", bool Sentinel = false)
{
    /// <summary>What the picker shows: the name, whether Sentinel is on it, its subscription and tenant, and how long it keeps logs.</summary>
    public string Label =>
        $"{Name}{(Sentinel ? " (Sentinel)" : "")} · {(SubscriptionName.Length > 0 ? SubscriptionName : SubscriptionId)}" +
        $"{(TenantId.Length > 0 ? $" · tenant {TenantId}" : "")}{(RetentionDays > 0 ? $" · keeps {RetentionDays} days" : "")}";
}

/// <summary>The workspaces found, how many subscriptions were looked in, and which refused.</summary>
/// <param name="ViaGraph">Found with Resource Graph, which leaves out subscriptions the sign-in can't read rather than naming them.</param>
public sealed record WorkspaceListing(List<LogAnalyticsWorkspace> Workspaces, int Subscriptions, List<string> Refused, bool ViaGraph = false);

public static class LogAnalyticsWorkspaces
{
    public const string ApiVersion = "2023-09-01";
    public const string SentinelApiVersion = "2024-03-01";
    public static string Path(string subscriptionId) => $"/subscriptions/{subscriptionId}/providers/Microsoft.OperationalInsights/workspaces?api-version={ApiVersion}";
    /// <summary>Sentinel is on a workspace when it has an onboarding state (ARM GET).</summary>
    public static string SentinelPath(string workspaceId) => $"{workspaceId}/providers/Microsoft.SecurityInsights/onboardingStates?api-version={SentinelApiVersion}";

    /// <summary>Resource Graph: every Log Analytics workspace in the given subscriptions, in one query (read-only KQL).</summary>
    public const string GraphQuery =
        "resources | where type =~ 'microsoft.operationalinsights/workspaces' " +
        "| project id, name, subscriptionId, customerId = tostring(properties.customerId), retentionInDays = toint(properties.retentionInDays)";

    /// <summary>
    /// The workspaces the sign-in can see in these subscriptions, Sentinel ones first. One Resource Graph query finds
    /// them across every subscription at once; when Resource Graph refuses or finds none, each subscription is listed
    /// (ARM GET, in parallel) so a refusal can be named in <see cref="WorkspaceListing.Refused"/>. Whether Sentinel is on
    /// each workspace is read in parallel; one that can't be read is listed as not Sentinel.
    /// </summary>
    public static async Task<WorkspaceListing> ListAsync(ArmClient arm, IEnumerable<AccessSubscription> subscriptions, CancellationToken ct = default,
        IProgress<string>? progress = null)
    {
        var subs = subscriptions.DistinctBy(s => s.Id, StringComparer.OrdinalIgnoreCase).ToList();
        var byId = subs.ToDictionary(s => s.Id, StringComparer.OrdinalIgnoreCase);
        var found = new List<(JsonElement Item, AccessSubscription Sub)>();
        var refused = new List<string>();
        progress?.Report($"Searching {subs.Count} subscription{(subs.Count == 1 ? "" : "s")} for Log Analytics workspaces…");
        var viaGraph = subs.Count > 0 && await GraphAsync(arm, subs, byId, found, ct);
        if (!viaGraph || found.Count == 0)
        {
            found.Clear();
            var done = 0;
            var lists = await Task.WhenAll(subs.Select(async sub =>
            {
                try { return (sub, (List<JsonElement>?)await arm.GetAllAsync(Path(sub.Id), sub.TenantId.Length > 0 ? sub.TenantId : null, ct), (string?)null); }
                catch (ArmException ex) { return (sub, null, $"{(sub.Name.Length > 0 ? sub.Name : sub.Id)} ({(int)ex.Status}{(ex.Code is { Length: > 0 } code ? $" {code}" : "")})"); }
                finally { progress?.Report($"Searched {Interlocked.Increment(ref done)} of {subs.Count} subscriptions for Log Analytics workspaces…"); }
            }));
            foreach (var (sub, items, why) in lists)
            {
                if (why is not null) refused.Add(why);
                foreach (var w in items ?? []) found.Add((w, sub));
            }
        }

        var workspaces = found.Select(f => Parse(f.Item, f.Sub)).Where(w => w is not null).Select(w => w!).DistinctBy(w => w.Id, StringComparer.OrdinalIgnoreCase).ToList();
        if (workspaces.Count > 0) progress?.Report($"Found {workspaces.Count} workspace{(workspaces.Count == 1 ? "" : "s")}. Checking which have Sentinel…");
        var withSentinel = await Task.WhenAll(workspaces.Select(async w =>
        {
            try { return w with { Sentinel = (await arm.GetAllAsync(SentinelPath(w.Id), w.TenantId.Length > 0 ? w.TenantId : null, ct)).Count > 0 }; }
            catch (ArmException) { return w; }
        }));
        return new WorkspaceListing(
            withSentinel.OrderByDescending(w => w.Sentinel).ThenBy(w => w.Name, StringComparer.OrdinalIgnoreCase).ThenBy(w => w.SubscriptionName, StringComparer.OrdinalIgnoreCase).ToList(),
            subs.Count, refused, viaGraph && found.Count > 0);
    }

    /// <summary>One Resource Graph query over every subscription (1,000 per request). False when Resource Graph refused.</summary>
    private static async Task<bool> GraphAsync(ArmClient arm, List<AccessSubscription> subs, Dictionary<string, AccessSubscription> byId,
        List<(JsonElement, AccessSubscription)> found, CancellationToken ct)
    {
        try
        {
            foreach (var tenant in subs.GroupBy(s => s.TenantId, StringComparer.OrdinalIgnoreCase))
            foreach (var batch in tenant.Select(s => s.Id).Chunk(1000))
            {
                string? skip = null;
                do
                {
                    var body = new Dictionary<string, object?>
                    {
                        ["subscriptions"] = batch,
                        ["query"] = GraphQuery,
                        ["options"] = new Dictionary<string, object?> { ["$top"] = 1000, ["$skipToken"] = skip, ["resultFormat"] = "objectArray" },
                    };
                    using var doc = await arm.PostAsync($"/providers/Microsoft.ResourceGraph/resources?api-version={ApiVersions.ResourceGraph}", body,
                        tenant.Key.Length > 0 ? tenant.Key : null, ct);
                    foreach (var row in doc.RootElement.GetProperty("data").EnumerateArray())
                    {
                        var sid = row.TryGetProperty("subscriptionId", out var x) ? x.GetString() ?? "" : "";
                        if (byId.TryGetValue(sid, out var sub)) found.Add((row.Clone(), sub));
                    }
                    skip = doc.RootElement.TryGetProperty("$skipToken", out var st) ? st.GetString() : null;
                } while (skip is not null);
            }
            return true;
        }
        catch (Exception ex) when (ex is ArmException or KeyNotFoundException or InvalidOperationException) { found.Clear(); return false; }
    }

    /// <summary>A workspace from an ARM list item (customerId under properties) or a Resource Graph row (projected flat).</summary>
    private static LogAnalyticsWorkspace? Parse(JsonElement w, AccessSubscription sub)
    {
        var props = w.TryGetProperty("properties", out var p) && p.ValueKind == JsonValueKind.Object ? p : w;
        var customerId = props.TryGetProperty("customerId", out var c) && c.ValueKind == JsonValueKind.String ? c.GetString() ?? "" : "";
        if (!Guid.TryParse(customerId, out _)) return null;
        var retention = props.TryGetProperty("retentionInDays", out var rd) && rd.ValueKind == JsonValueKind.Number ? rd.GetInt32() : 0;
        var id = w.TryGetProperty("id", out var i) ? i.GetString() ?? "" : "";
        if (id.Length == 0) return null;
        return new LogAnalyticsWorkspace(id, w.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "", customerId, sub.Id, retention, sub.Name, sub.TenantId);
    }

    /// <summary>
    /// The subscriptions to look in: every enabled one the sign-in can see in the tenant (a Sentinel workspace usually
    /// sits in a security subscription that wasn't scanned), plus the scanned ones. ARM GET only.
    /// </summary>
    public static async Task<List<AccessSubscription>> SearchScopeAsync(ArmClient arm, string? tenantId, IEnumerable<AccessSubscription> scanned, CancellationToken ct = default)
    {
        var list = scanned.ToList();
        foreach (var s in await arm.GetAllAsync($"/subscriptions?api-version={AccessDiscovery.ApiResources}", string.IsNullOrEmpty(tenantId) ? null : tenantId, ct))
        {
            var id = s.TryGetProperty("subscriptionId", out var sid) ? sid.GetString() ?? "" : "";
            var state = s.TryGetProperty("state", out var st) ? st.GetString() ?? "" : "";
            var tid = s.TryGetProperty("tenantId", out var t) ? t.GetString() ?? "" : tenantId ?? "";
            if (id.Length == 0 || state.Length > 0 && !state.Equals("Enabled", StringComparison.OrdinalIgnoreCase)) continue;   // disabled or past due
            if (!string.IsNullOrEmpty(tenantId) && tid.Length > 0 && !tid.Equals(tenantId, StringComparison.OrdinalIgnoreCase)) continue;   // Lighthouse: another tenant's
            if (list.Any(x => x.Id.Equals(id, StringComparison.OrdinalIgnoreCase))) continue;
            list.Add(new AccessSubscription { Id = id, Name = s.TryGetProperty("displayName", out var n) ? n.GetString() ?? "" : "", TenantId = tid });
        }
        return list;
    }

    /// <summary>What the picker says under it: what was found, or why nothing was.</summary>
    public static string StatusText(WorkspaceListing r, bool chosen, bool singleSubscription)
    {
        var refused = r.Refused.Count == 0 ? "" : $" {r.Refused.Count} subscription{(r.Refused.Count == 1 ? "" : "s")} refused the read: {string.Join(", ", r.Refused.Take(3))}{(r.Refused.Count > 3 ? $" and {r.Refused.Count - 3} more" : "")}. Listing workspaces needs Reader (or Log Analytics Reader) there.";
        if (r.Subscriptions == 0)
            return "Your sign-in can't see any subscription in this tenant, so there are no workspaces to list. If your Reader role is PIM-eligible, activate it, then choose Log Analytics again.";
        if (r.Workspaces.Count == 0)
            return $"No Log Analytics workspaces found in the {r.Subscriptions} subscription{(r.Subscriptions == 1 ? "" : "s")} your sign-in can see{(singleSubscription ? " (this snapshot is limited to one subscription)" : "")}.{refused}";
        var graph = r.ViaGraph ? " Searched with Resource Graph, which includes only the subscriptions your sign-in can read." : "";
        if (chosen) return (refused + graph).Trim();
        var sentinel = r.Workspaces.Count(w => w.Sentinel);
        return $"{(sentinel == 0 ? $"{r.Workspaces.Count} workspaces" : $"{sentinel} Sentinel workspace{(sentinel == 1 ? "" : "s")}")} found. Choose the one that holds your Entra audit logs.{refused}{graph}";
    }

    /// <summary>The one to use without asking: the only Sentinel workspace, or the only workspace. Null when there's a choice to make.</summary>
    public static LogAnalyticsWorkspace? Obvious(IReadOnlyList<LogAnalyticsWorkspace> list) =>
        list.Count(w => w.Sentinel) == 1 ? list.Single(w => w.Sentinel) : list.Count == 1 ? list[0] : null;
}

/// <summary>
/// Log Analytics queries are a POST, so they get their own guard: POST only to a workspace's /query endpoint on the
/// query API, and only KQL queries (a control command, which starts with a dot, is refused). KQL queries can't write.
/// </summary>
public sealed class LogAnalyticsReadOnlyGuard : DelegatingHandler
{
    private static readonly Regex QueryPath = new(@"^/v1/workspaces/[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/query$", RegexOptions.IgnoreCase);

    public static bool IsAllowed(HttpMethod method, Uri uri, string? body) =>
        method == HttpMethod.Post && uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort && uri.UserInfo.Length == 0 && uri.Host.Equals(LogAnalyticsClient.Endpoint.Host, StringComparison.OrdinalIgnoreCase)
        && QueryPath.IsMatch(uri.AbsolutePath) && uri.Query.Length == 0 && IsReadOnlyQuery(body);

    /// <summary>The body is {"query": "...", ...} and the query is KQL, not a control command.</summary>
    public static bool IsReadOnlyQuery(string? body)
    {
        if (string.IsNullOrWhiteSpace(body)) return false;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("query", out var q) || q.ValueKind != JsonValueKind.String) return false;
            var kql = q.GetString() ?? "";
            return kql.Trim().Length > 0 && !kql.Split('\n').Any(line => line.TrimStart().StartsWith('.'));
        }
        catch (JsonException) { return false; }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(ct);
        if (!IsAllowed(request.Method, request.RequestUri!, body))
            throw new ReadOnlyViolationException($"Blocked {request.Method} {request.RequestUri!.AbsolutePath}: AzScope only runs read-only queries.");
        return await base.SendAsync(request, ct);
    }
}

/// <summary>A query's rows, and the error a 200 answer carried when it was only partial (null when complete).</summary>
public sealed record LogAnalyticsResult(List<Dictionary<string, JsonElement>> Rows, string? PartialError);

/// <summary>Runs KQL queries against a Log Analytics workspace as the signed-in user (delegated token, never an app token).</summary>
public sealed class LogAnalyticsClient : IDisposable
{
    public static readonly Uri Endpoint = new("https://api.loganalytics.io");
    public const string Scope = "https://api.loganalytics.io/.default";
    private readonly HttpClient _http;
    private readonly TokenCredential _credential;
    private readonly string? _tenantId;

    public LogAnalyticsClient(TokenCredential credential, string? tenantId = null, HttpMessageHandler? inner = null)
    {
        _credential = credential;
        _tenantId = string.IsNullOrEmpty(tenantId) ? null : tenantId;
        var guard = new LogAnalyticsReadOnlyGuard { InnerHandler = new RetryHandler { InnerHandler = inner ?? new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) } } };
        _http = new HttpClient(guard) { BaseAddress = Endpoint, Timeout = TimeSpan.FromMinutes(3) };
    }

    /// <summary>
    /// The rows of the query's first table, as column name to value, and whether the answer was only partial: Azure Monitor
    /// can answer 200 with the tables and an error object (code PartialError) when some of the data couldn't be returned.
    /// </summary>
    public async Task<LogAnalyticsResult> QueryAsync(string workspaceId, string kql, DateTimeOffset from, DateTimeOffset to, CancellationToken ct = default)
    {
        var token = await _credential.GetTokenAsync(new TokenRequestContext([Scope], tenantId: _tenantId), ct);
        if (Auth.DelegatedCredential.IsAppToken(token.Token))
            throw new InvalidOperationException("The credential returned an application token. AzScope only runs as the signed-in user.");
        var body = JsonSerializer.Serialize(new { query = kql, timespan = $"{from.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}/{to.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}" });
        using var req = new HttpRequestMessage(HttpMethod.Post, $"/v1/workspaces/{workspaceId}/query") { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);
        using var resp = await _http.SendAsync(req, ct);
        var text = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            string? code = null; var message = text;
            try
            {
                using var err = JsonDocument.Parse(text);
                if (err.RootElement.TryGetProperty("error", out var e))
                {
                    code = e.TryGetProperty("code", out var c) ? c.GetString() : null;
                    message = e.TryGetProperty("message", out var m) ? m.GetString() ?? text : text;
                    if (e.TryGetProperty("innererror", out var inner) && inner.TryGetProperty("message", out var im)) message += $" {im.GetString()}";
                }
            }
            catch (JsonException) { }
            throw new ArmException(resp.StatusCode, $"Log Analytics {(int)resp.StatusCode} {code}: {message}", code);
        }
        using var doc = JsonDocument.Parse(text);
        var rows = new List<Dictionary<string, JsonElement>>();
        var partial = PartialError(doc.RootElement);
        if (!doc.RootElement.TryGetProperty("tables", out var tables) || tables.ValueKind != JsonValueKind.Array || tables.GetArrayLength() == 0) return new(rows, partial);
        var table = tables[0];
        var columns = table.GetProperty("columns").EnumerateArray().Select(c => c.GetProperty("name").GetString() ?? "").ToList();
        foreach (var row in table.GetProperty("rows").EnumerateArray())
        {
            var d = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
            var i = 0;
            foreach (var cell in row.EnumerateArray()) { if (i < columns.Count) d[columns[i]] = cell.Clone(); i++; }
            rows.Add(d);
        }
        return new(rows, partial);
    }

    /// <summary>The error a successful (200) answer carries, as "code: message" with any details, or null when it has none.</summary>
    internal static string? PartialError(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("error", out var e) || e.ValueKind != JsonValueKind.Object) return null;
        var code = e.TryGetProperty("code", out var c) && c.ValueKind == JsonValueKind.String ? c.GetString() : null;
        var parts = new List<string>();
        if (e.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(m.GetString())) parts.Add(m.GetString()!.Trim());
        if (e.TryGetProperty("details", out var details) && details.ValueKind == JsonValueKind.Array)
            foreach (var d in details.EnumerateArray())
            {
                if (d.ValueKind != JsonValueKind.Object) continue;
                var text = d.TryGetProperty("innererror", out var ie) && ie.ValueKind == JsonValueKind.Object && ie.TryGetProperty("message", out var im) && im.ValueKind == JsonValueKind.String ? im.GetString()
                    : d.TryGetProperty("message", out var dm) && dm.ValueKind == JsonValueKind.String ? dm.GetString() : null;
                if (!string.IsNullOrWhiteSpace(text) && !parts.Contains(text.Trim())) parts.Add(text.Trim());
            }
        var label = string.IsNullOrWhiteSpace(code) ? "PartialError" : code;
        return parts.Count == 0 ? label : $"{label}: {string.Join(" ", parts)}";
    }

    public void Dispose() => _http.Dispose();
}
