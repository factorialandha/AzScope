using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzScope.Core.Access;

/// <summary>
/// Bulk operations in the Entra admin center ("Create bulk job", "started (bulk)", "Bulk create users - finished (bulk)").
/// The activity name alone doesn't say what the job did, and some are logged under DirectoryManagement, which would
/// otherwise suggest Global Administrator. This reads the kind of job from the entry's additional details and target
/// resources, names it in the activity ("Create bulk job: Bulk invite users") and maps it to the narrowest built-in role.
/// A download or export only reads, so it isn't counted as a change. A job whose kind isn't recorded needs no particular
/// role as far as the log can tell, so it's shown as not mapped rather than as Global Administrator.
/// </summary>
public static partial class BulkJobs
{
    /// <summary>The kinds the Entra admin center runs as bulk jobs, most specific first, and the role each needs (null: reads only).</summary>
    private static readonly (Regex Match, string Kind, string? Role)[] Kinds =
    [
        (Rx(@"download|export"), "Download or export", null),
        (Rx(@"hardware\s*(oath\s*)?token|authentication\s*device"), "Upload hardware OATH tokens", EntraRoles.GlobalAdministrator),
        // The newer bulk operations service ("CreateBulkJob") also runs role assignment, group and device jobs.
        // https://learn.microsoft.com/entra/fundamentals/bulk-operations
        (Rx(@"role\s*assignment|roleassignment"), "Role assignments", EntraRoles.PrivilegedRoleAdministrator),
        (Rx(@"administrative\s*unit"), "Administrative unit members", EntraRoles.PrivilegedRoleAdministrator),
        (Rx(@"group\s*member|import\s*member|remove\s*member|member.*group"), "Group members", EntraRoles.GroupsAdministrator),
        (Rx(@"\bgroups?\b"), "Groups", EntraRoles.GroupsAdministrator),
        (Rx(@"invite"), "Bulk invite users", EntraRoles.UserAdministrator),
        (Rx(@"restore"), "Bulk restore deleted users", EntraRoles.UserAdministrator),
        (Rx(@"delete\s*users?|users?\s*delete"), "Bulk delete users", EntraRoles.UserAdministrator),
        (Rx(@"create\s*users?|users?\s*create|import\s*users?|add\s*users?"), "Bulk create users", EntraRoles.UserAdministrator),
        (Rx(@"device"), "Devices", EntraRoles.CloudDeviceAdministrator),
    ];

    private static Regex Rx(string p) => new(p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    [GeneratedRegex(@"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", RegexOptions.IgnoreCase)]
    private static partial Regex Guid();

    /// <summary>A bulk job entry: "Create bulk job", "CreateBulkJob", "started (bulk)", "… - finished (bulk)".</summary>
    public static bool IsJob(string activity) =>
        activity.Contains("bulk job", StringComparison.OrdinalIgnoreCase) || activity.Contains("bulkjob", StringComparison.OrdinalIgnoreCase)
        || activity.Contains("(bulk)", StringComparison.OrdinalIgnoreCase);

    /// <summary>The kind the activity names, or null when it doesn't name one.</summary>
    public static (string Kind, string? Role)? Classify(string text)
    {
        foreach (var (m, kind, role) in Kinds)
            if (m.IsMatch(text)) return (kind, role);
        return null;
    }

    /// <summary>The narrowest role a bulk job needs: by its kind, or null when the kind isn't known or it only reads.</summary>
    public static string? Needs(string activity) => Classify(activity)?.Role;

    /// <summary>
    /// A job from the newer bulk operations service ("CreateBulkJob") whose kind isn't recorded: the entry only says it ran
    /// against the directory, and each change the job makes (an "Add member to group", say) is logged as its own entry and
    /// mapped there. So the job entry itself isn't counted as a change. Seen on a real tenant 2026-12-04: CreateBulkJob
    /// with target "Directory" and no details, followed by hundreds of "Add member to group" entries.
    /// </summary>
    public static bool CoveredByItsChanges(string activity) =>
        activity.Contains("bulkjob", StringComparison.OrdinalIgnoreCase) && Classify(activity) is null;

    /// <summary>A download or export job: it reads, so it isn't counted as a change.</summary>
    public static bool ReadsOnly(string activity) => IsJob(activity) && Classify(activity) is { Role: null };

    /// <summary>
    /// The activity as shown: a bulk job that doesn't name its kind gets the kind from its details,
    /// "Create bulk job: Bulk invite users", or "Create bulk job (kind not recorded)".
    /// </summary>
    public static string Name(string activity, JsonElement? additionalDetails, JsonElement? targetResources)
    {
        if (!IsJob(activity) || Classify(activity) is not null) return activity;
        var detail = Detail(additionalDetails, targetResources);
        if (detail is null) return $"{activity} (kind not recorded)";
        return Classify(detail) is { } k ? $"{activity}: {k.Kind}" : $"{activity}: {detail}";
    }

    /// <summary>
    /// From the entry's details, the text that says what the job did: a detail whose key names the job, operation or
    /// type, else a target resource's name or type. Ids and long values are skipped, and a target's name is
    /// used only when it names a known kind, so a person's name never becomes the activity.
    /// </summary>
    public static string? Detail(JsonElement? additionalDetails, JsonElement? targetResources)
    {
        var found = new List<string>();
        if (additionalDetails is { ValueKind: JsonValueKind.Array } ad)
            foreach (var d in ad.EnumerateArray())
            {
                var key = Text(d, "key") ?? "";
                if (Text(d, "value") is { } v && Readable(v) && !Generic(v) && Regex.IsMatch(key, "job|operation|type|bulk|template|action|name", RegexOptions.IgnoreCase)) found.Add(v);
            }
        // A target's name is used only when it names a known kind: for a user job it is often a person's name.
        var names = new List<string>();
        if (targetResources is { ValueKind: JsonValueKind.Array } tr)
            foreach (var t in tr.EnumerateArray())
            {
                // "Directory" or "Other" only says the job ran against the tenant, not what it did.
                if (Text(t, "type") is { } type && Readable(type) && !Generic(type)) found.Add(type);
                if (Text(t, "displayName") is { } name && Readable(name)) names.Add(name);
                // The newer bulk service records the job's settings as modified properties (name and new value).
                if (t.ValueKind == JsonValueKind.Object && t.TryGetProperty("modifiedProperties", out var mp) && mp.ValueKind == JsonValueKind.Array)
                    foreach (var m in mp.EnumerateArray())
                    {
                        if (Text(m, "displayName") is { } pn && Readable(pn)) names.Add(pn);
                        if (Text(m, "newValue") is { } nv && Readable(nv.Trim('"', '[', ']'))) names.Add(nv.Trim('"', '[', ']'));
                    }
            }
        // The first that names a known kind; else the first readable detail or target type.
        return found.Concat(names).FirstOrDefault(f => Classify(f) is not null) ?? found.FirstOrDefault();
    }

    private static bool Generic(string type) => type.Trim().ToLowerInvariant() is "directory" or "other" or "tenant";

    private static bool Readable(string v) => v.Length is > 2 and <= 80 && !Guid().IsMatch(v.Trim()) && v.Any(char.IsLetter);

    private static string? Text(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } s ? s.Trim() : null;
}
