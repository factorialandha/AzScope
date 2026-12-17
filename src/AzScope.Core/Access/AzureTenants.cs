using System.Text.Json;
using System.Text.RegularExpressions;
using AzScope.Core.Discovery;

namespace AzScope.Core.Access;

/// <summary>A Microsoft Entra tenant the sign-in can reach: its id, display name and default domain.</summary>
public sealed record TenantInfo(string Id, string Name = "", string Domain = "")
{
    /// <summary>"Contoso (contoso.onmicrosoft.com)", or the id when nothing else is known.</summary>
    public string Label => Name.Length > 0 ? (Domain.Length > 0 ? $"{Name} ({Domain})" : Name) : Domain.Length > 0 ? Domain : Id;
}

/// <summary>
/// The tenants the signed-in account belongs to (home tenant and guest tenants), from ARM's tenant list. GET only.
/// It lists Entra-only tenants too, so a tenant with no subscription can still be scanned for Entra.
/// </summary>
public static class AzureTenants
{
    public const string ApiVersion = "2022-12-01";
    public static string Path => $"/tenants?api-version={ApiVersion}";

    private static readonly Regex Guid_ = new("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$");
    private static readonly Regex Domain = new(@"^(?=.{4,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$");

    public static async Task<List<TenantInfo>> ListAsync(ArmClient arm, CancellationToken ct = default)
    {
        var list = new List<TenantInfo>();
        foreach (var t in await arm.GetAllAsync(Path, null, ct))
        {
            var id = Str(t, "tenantId");
            if (id.Length == 0) continue;
            var domain = Str(t, "defaultDomain");
            if (domain.Length == 0 && t.TryGetProperty("domains", out var d) && d.ValueKind == JsonValueKind.Array)
                domain = d.EnumerateArray().Select(x => x.GetString() ?? "").FirstOrDefault(x => x.Length > 0) ?? "";
            list.Add(new TenantInfo(id, Str(t, "displayName"), domain));
        }
        return list.DistinctBy(t => t.Id, StringComparer.OrdinalIgnoreCase)
            .OrderBy(t => t.Name.Length == 0).ThenBy(t => t.Label, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>A tenant typed by hand: a tenant id (GUID) or a domain such as contoso.onmicrosoft.com. Null when it's neither.</summary>
    public static string? Normalize(string text)
    {
        var t = text.Trim().TrimEnd('/');
        if (Guid_.IsMatch(t)) return t.ToLowerInvariant();
        if (Domain.IsMatch(t)) return t.ToLowerInvariant();
        return null;
    }

    private static string Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
}
