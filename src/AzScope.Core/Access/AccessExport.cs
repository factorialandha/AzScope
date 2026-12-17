using System.Net;
using System.Text;
using AzScope.Core.Export;
using AzScope.Core.Model;

namespace AzScope.Core.Access;

/// <summary>One role assignment, flattened for tables, CSV and the HTML report.</summary>
public sealed record AccessRow(
    AccessAssignment Assignment, string Principal, string PrincipalKind, string Role, bool Custom, bool Privileged,
    string Level, string ScopeName, string Scope, string Inheritance, string State, string Subscriptions, Severity? Risk, string Why)
{
    public string RoleKind => Custom ? "Custom" : "Built-in";
    public string RiskText => Risk?.ToString() ?? "";
    public int RiskRank => Risk is null ? -1 : (int)Risk;

    /// <summary>Where to see the assignment in the Azure portal (its scope's Access control blade).</summary>
    public string PortalUrl => AccessRows.PortalUrl(Assignment.Scope);
}

/// <summary>One person or app in a group, for the detail panel's member list.</summary>
public sealed record GroupMemberLine(string Name, string Kind, string Status, string Through, int Rank);

/// <summary>A group's member list: who is in it now, who can activate a membership through PIM for Groups, and who is disabled.</summary>
public static class GroupMemberLines
{
    /// <summary>Members first, then PIM-eligible, then disabled accounts; by name within each. Empty when the group's members weren't read.</summary>
    public static List<GroupMemberLine> For(AccessReport r, string groupId) =>
        !r.MembersRead(groupId) ? [] : r.MembersOf(groupId).Select(m =>
        {
            var kind = m.Kind switch
            {
                PrincipalKind.User => m.Guest ? "Guest user" : "User",
                PrincipalKind.ServicePrincipal => "Service principal",
                PrincipalKind.ManagedIdentity => "Managed identity",
                _ => "Unknown",
            };
            var name = m.UserPrincipalName is { Length: > 0 } upn && m.DisplayName.Length > 0 && !upn.Equals(m.DisplayName, StringComparison.OrdinalIgnoreCase)
                ? $"{m.DisplayName} ({upn})" : m.Label;
            var until = m.EligibleUntil is { } d ? $" until {d.ToLocalTime():dd MMM yyyy}" : "";
            var (status, rank) = (m.Eligible, m.Enabled) switch
            {
                (_, false) => (m.Eligible ? "Disabled (eligible, doesn't count)" : "Disabled (doesn't count)", 2),
                (true, _) => ($"Eligible (PIM for Groups){until}", 1),
                _ => ("Member", 0),
            };
            return new GroupMemberLine(name, kind, status, m.Through ?? "", rank);
        }).OrderBy(x => x.Rank).ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>"12 members, 2 eligible through PIM for Groups, 1 disabled", or why the list is missing.</summary>
    public static string Header(AccessReport r, string groupId)
    {
        if (!r.MembersRead(groupId)) return r.GroupMembersNote ?? "This group's members weren't read.";
        var all = r.MembersOf(groupId);
        var disabled = all.Count(m => m.Enabled == false);
        var eligible = all.Count(m => m.Eligible && m.Enabled != false);
        var members = all.Count - disabled - eligible;
        var text = $"{members} {(members == 1 ? "member" : "members")} (nested groups included)";
        if (eligible > 0) text += $", {eligible} eligible through PIM for Groups";
        if (disabled > 0) text += $", {disabled} disabled";
        if (!r.GroupEligibleRead.Contains(groupId, StringComparer.OrdinalIgnoreCase)) text += ". PIM for Groups eligibility wasn't read" + (r.GroupEligibleNote is { Length: > 0 } n ? $": {n}" : ".");
        return text;
    }
}

public static class AccessRows
{
    public static List<AccessRow> Build(AccessReport r)
    {
        var byResource = r.Findings.GroupBy(f => f.ResourceId, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        return r.Assignments.Select(a =>
        {
            var p = r.Principal(a.PrincipalId);
            var role = r.Role(a.RoleDefinitionId);
            var findings = byResource.GetValueOrDefault(a.Id) ?? [];
            return new AccessRow(a, AccessAnalyzer.PrincipalLabel(a, p), AccessAnalyzer.WithMembers(r, a.PrincipalId, AccessAnalyzer.KindLabel(a, p)), a.RoleName, role?.IsCustom ?? false,
                AccessAnalyzer.IsPrivileged(r, a), AccessIds.LevelText(a.Level), AccessIds.ScopeName(a.Scope, r), a.Scope, Inheritance(a, r), StateText(a),
                string.Join(", ", a.SubscriptionIds.Select(r.SubscriptionName)),
                findings.Count == 0 ? null : findings.Max(f => f.Severity), string.Join(" ", findings.Select(f => f.Title + ".")));
        }).OrderByDescending(x => x.RiskRank).ThenByDescending(x => x.Privileged).ThenBy(x => x.Assignment.Level).ThenBy(x => x.Principal, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static string Inheritance(AccessAssignment a, AccessReport? r = null) => a.Level switch
    {
        ScopeLevel.Root => "Inherited from the tenant root",
        ScopeLevel.ManagementGroup => $"Inherited from management group {AccessIds.ScopeName(a.Scope, r)}",
        ScopeLevel.Subscription => "Direct on the subscription",
        ScopeLevel.ResourceGroup => "Direct on a resource group",
        _ => "Direct on a resource",
    };

    public static string StateText(AccessAssignment a) =>
        a.State == AssignmentState.Eligible ? $"PIM eligible{Until(a.EndsAt)}"
        : a.PimActivated ? $"Activated via PIM{Until(a.EndsAt)}"
        : "Active (permanent)";

    private static string Until(DateTimeOffset? d) => d is { } x ? $", until {x:dd MMM yyyy}" : "";

    /// <summary>The scope's Access control (IAM) blade in the Azure portal. Opening it only views; nothing is changed.</summary>
    public static string PortalUrl(string scope) => AccessIds.LevelOf(scope) switch
    {
        ScopeLevel.Root => "https://portal.azure.com/#view/Microsoft_Azure_ManagementGroups/ManagementGroupBrowseBlade",
        ScopeLevel.ManagementGroup => $"https://portal.azure.com/#view/Microsoft_Azure_ManagementGroups/ManagmentGroupDrilldownMenuBlade/~/iam/mgId/{Uri.EscapeDataString(scope.TrimEnd('/').Split('/')[^1])}",
        _ => $"https://portal.azure.com/#@/resource{scope.TrimEnd('/')}/users",
    };

    /// <summary>The scope chain from the top down: Tenant root › management group › subscription › resource group › resource.</summary>
    public static string ScopeChain(AccessAssignment a, AccessReport r)
    {
        var parts = new List<string>();
        var s = a.Scope.TrimEnd('/');
        switch (a.Level)
        {
            case ScopeLevel.Root: parts.Add("Tenant root"); break;
            case ScopeLevel.ManagementGroup: parts.Add("Management group " + s.Split('/')[^1]); break;
            default:
                var seg = s.Split('/', StringSplitOptions.RemoveEmptyEntries);
                parts.Add("Subscription " + r.SubscriptionName(seg[1]));
                if (seg.Length >= 4) parts.Add("Resource group " + seg[3]);
                if (seg.Length > 4) parts.Add($"{seg[^2]} {seg[^1]}");
                break;
        }
        return string.Join(" › ", parts);
    }
}

public static class AccessCsv
{
    public static IEnumerable<(string Name, string Content)> All(AccessReport r)
    {
        yield return ("access-assignments.csv", Assignments(r));
        yield return ("access-findings.csv", Findings(r));
        yield return ("access-custom-roles.csv", CustomRoles(r));
        foreach (var x in EntraCsv.All(r)) yield return x;
    }

    public static string Assignments(AccessReport r) =>
        Csv.Table(["Risk", "Principal", "Principal type", "Principal id", "Role", "Role type", "Privileged", "Scope level", "Scope", "Inheritance", "State", "Applies to", "Condition", "Why flagged", "Assignment id"],
            AccessRows.Build(r).Select(x => new[]
            {
                x.RiskText, x.Principal, x.PrincipalKind, x.Assignment.PrincipalId, x.Role, x.RoleKind, x.Privileged ? "yes" : "", x.Level, x.Scope,
                x.Inheritance, x.State, x.Subscriptions, x.Assignment.Condition ?? "", x.Why, x.Assignment.Id,
            }));

    /// <param name="entra">Null for every finding, true for the Entra page's, false for resource access.</param>
    public static string Findings(AccessReport r, bool? entra = null) =>
        Csv.Table(["Severity", "Code", "Finding", "Detail", "Subscription", "Resource id"],
            (entra is null ? r.Findings : entra.Value ? AccessAnalyzer.EntraFindings(r) : AccessAnalyzer.ResourceFindings(r)).Select(f => new[] { f.Severity.ToString(), f.Code, f.Title, f.Detail, f.SubscriptionId is null ? "" : r.SubscriptionName(f.SubscriptionId), f.ResourceId }));

    public static string CustomRoles(AccessReport r) =>
        Csv.Table(["Role", "Id", "Actions", "Not actions", "Data actions", "Assignable scopes", "Assignments"],
            r.Roles.Where(x => x.IsCustom).Select(x => new[]
            {
                x.RoleName, x.Name, string.Join(" ", x.Actions), string.Join(" ", x.NotActions), string.Join(" ", x.DataActions), string.Join(" ", x.AssignableScopes),
                r.Assignments.Count(a => AccessIds.RoleGuid(a.RoleDefinitionId).Equals(x.Name, StringComparison.OrdinalIgnoreCase)).ToString(System.Globalization.CultureInfo.InvariantCulture),
            }));

    public static async Task WriteAsync(AccessReport r, string folder)
    {
        Directory.CreateDirectory(folder);
        foreach (var (name, content) in All(r))
            await File.WriteAllTextAsync(Path.Combine(folder, name), content, new UTF8Encoding(true));
    }
}

/// <summary>A standalone, self-contained HTML access report: findings and every assignment, with a search box. Opens offline.</summary>
public static class AccessHtml
{
    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static string Render(AccessReport r, string? title = null)
    {
        var rows = AccessRows.Build(r);
        var sb = new StringBuilder();
        sb.Append("""
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access report</title>
<style>
:root{--bg:#f6f7f9;--panel:#fff;--text:#1b1f24;--muted:#5b6470;--border:#d9dde3;--bad:#b42318;--badsoft:#fde8e7;--warn:#9a5b00;--warnsoft:#fff3da;--ok:#1a7f37;--oksoft:#e3f4e8;--primary:#0f62c9}
@media (prefers-color-scheme:dark){:root{--bg:#14171b;--panel:#1c2026;--text:#e6e9ed;--muted:#9aa3ad;--border:#2e343c;--bad:#ff8a80;--badsoft:#3a1e1d;--warn:#f0b35a;--warnsoft:#3a2d17;--ok:#6fd08c;--oksoft:#18301f;--primary:#6aa7ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 "Segoe UI",system-ui,sans-serif}
main{max-width:1400px;margin:0 auto;padding:24px 16px}h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px}
.muted{color:var(--muted)}.note{background:var(--warnsoft);border:1px solid var(--border);border-radius:6px;padding:8px 12px;margin:12px 0}
.wrap{overflow-x:auto;background:var(--panel);border:1px solid var(--border);border-radius:8px}
table{border-collapse:collapse;width:100%}th,td{padding:7px 10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{position:sticky;top:0;background:var(--panel);font-weight:600;white-space:nowrap}tr:last-child td{border-bottom:0}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600}
.High{background:var(--badsoft);color:var(--bad)}.Medium{background:var(--warnsoft);color:var(--warn)}.Low,.Info{background:var(--oksoft);color:var(--ok)}
input[type=search]{width:min(420px,100%);padding:7px 10px;border:1px solid var(--border);border-radius:6px;background:var(--panel);color:var(--text);margin:8px 0}
code{font-family:Consolas,monospace;font-size:12px;word-break:break-all}a{color:var(--primary)}
@media print{input{display:none}th{position:static}}
</style></head><body><main>
""");
        sb.Append($"<h1>{E(title ?? "Access report")}</h1>");
        sb.Append($"<div class=\"muted\">{E(AccessAnalyzer.Summary(r))}. {E(r.Source)} as {E(r.CollectedBy)}, {r.CollectedAt:dd MMM yyyy HH:mm} UTC. Read-only: nothing was changed.</div>");
        foreach (var w in r.ResourceNotes()) sb.Append($"<div class=\"note\">{E(w)}</div>");

        sb.Append("<h2>Findings</h2>");
        if (r.Findings.Count == 0) sb.Append("<p class=\"muted\">No risky assignments found.</p>");
        else
        {
            sb.Append("<div class=\"wrap\"><table><thead><tr><th>Risk</th><th>Finding</th><th>Detail</th><th>Subscription</th></tr></thead><tbody>");
            foreach (var f in r.Findings)
                sb.Append($"<tr><td><span class=\"pill {f.Severity}\">{f.Severity}</span></td><td><strong>{E(f.Title)}</strong><div class=\"muted\"><code>{E(f.Code)}</code></div></td><td>{E(f.Detail)}</td><td>{E(f.SubscriptionId is null ? "" : r.SubscriptionName(f.SubscriptionId))}</td></tr>");
            sb.Append("</tbody></table></div>");
        }

        sb.Append("<h2>All assignments</h2><input type=\"search\" id=\"q\" placeholder=\"Search principal, role, scope or policy\" aria-label=\"Search assignments\">");
        sb.Append("<div class=\"wrap\"><table id=\"all\"><thead><tr><th>Risk</th><th>Principal</th><th>Type</th><th>Role</th><th>Scope</th><th>Inheritance</th><th>State</th><th>Applies to</th></tr></thead><tbody>");
        foreach (var x in rows)
            sb.Append($"<tr><td>{(x.Risk is { } s ? $"<span class=\"pill {s}\">{s}</span>" : "")}</td><td>{E(x.Principal)}</td><td>{E(x.PrincipalKind)}</td>" +
                      $"<td>{E(x.Role)}{(x.Custom ? " <span class=\"muted\">(custom)</span>" : "")}</td><td>{E(x.Level)}: {E(x.ScopeName)}<div><code>{E(x.Scope)}</code></div></td>" +
                      $"<td>{E(x.Inheritance)}</td><td>{E(x.State)}</td><td>{E(x.Subscriptions)}</td></tr>");
        sb.Append("</tbody></table></div>");

        if (r.Entra is { } entra)
        {
            sb.Append($"<h2>Entra roles</h2><div class=\"muted\">{E(EntraAnalyzer.Summary(r))}</div>");
            foreach (var n in r.EntraNotes()) sb.Append($"<div class=\"note\">{E(n)}</div>");
            var er = EntraRows.Build(r);
            if (er.Count > 0)
            {
                sb.Append("<div class=\"wrap\"><table class=\"filter\"><thead><tr><th>Risk</th><th>Principal</th><th>Type</th><th>Role</th><th>Scope</th><th>State</th><th>Activation</th></tr></thead><tbody>");
                foreach (var x in er)
                    sb.Append($"<tr><td>{(x.Risk is { } s ? $"<span class=\"pill {s}\">{s}</span>" : "")}</td><td>{E(x.Principal)}</td><td>{E(x.PrincipalKind)}</td>" +
                              $"<td>{E(x.Role)}{(x.Privileged ? " <span class=\"muted\">(privileged)</span>" : "")}</td><td>{E(x.Scope)}</td><td>{E(x.State)}</td><td>{E(x.Activation)}</td></tr>");
                sb.Append("</tbody></table></div>");
            }
            if (entra.AuditRead == true)
            {
                sb.Append($"<h2>Least privilege</h2><div class=\"muted\">What each privileged Entra role holder changed in {E(entra.AuditWindowText())}, from the directory audit log. Reads aren't logged, so check before changing a role.</div>");
                var lp = EntraLeastPrivilege.Review(r);
                if (lp.Count > 0)
                {
                    sb.Append("<div class=\"wrap\"><table class=\"filter\"><thead><tr><th>Risk</th><th>Principal</th><th>Roles held</th><th>What they changed</th><th>Would need</th><th>Suggestion</th></tr></thead><tbody>");
                    foreach (var x in lp)
                        sb.Append($"<tr><td>{(x.Risk is { } s ? $"<span class=\"pill {s}\">{s}</span>" : "")}</td><td>{E(x.Principal)}</td><td>{E(x.HeldRoles)}</td><td>{E(x.ActivityText)}</td><td>{E(x.NeededRoles)}</td><td>{E(x.Suggestion)}</td></tr>");
                    sb.Append("</tbody></table></div>");
                }
            }
            sb.Append("<h2>Conditional Access</h2>");
            var cr = EntraRows.Policies(r);
            if (entra.SecurityDefaults == true) sb.Append("<p class=\"muted\">Security defaults are on.</p>");
            if (cr.Count == 0) sb.Append(entra.ConditionalAccessRead ? "<p class=\"muted\">No Conditional Access policies.</p>" : "<p class=\"muted\">Conditional Access wasn't readable.</p>");
            else
            {
                sb.Append("<div class=\"wrap\"><table class=\"filter\"><thead><tr><th>Risk</th><th>Policy</th><th>State</th><th>Users</th><th>Apps</th><th>Conditions</th><th>Grant</th></tr></thead><tbody>");
                foreach (var x in cr)
                    sb.Append($"<tr><td>{(x.Risk is { } s ? $"<span class=\"pill {s}\">{s}</span>" : "")}</td><td>{E(x.Policy.DisplayName)}</td><td>{E(x.State)}</td><td>{E(x.Users)}</td><td>{E(x.Apps)}</td><td>{E(x.Conditions)}</td><td>{E(x.Grant)}</td></tr>");
                sb.Append("</tbody></table></div>");
            }
        }
        if (r.Entra is { } en2)
        {
            if (en2.ConditionalAccessRead)
            {
                sb.Append("<h2>Conditional Access gaps</h2><div class=\"muted\">Microsoft's baseline policies, and whether an enabled policy covers each one.</div>");
                sb.Append("<div class=\"wrap\"><table class=\"filter\"><thead><tr><th>Scenario</th><th>Status</th><th>Policies</th><th>Why it matters</th></tr></thead><tbody>");
                foreach (var g in EntraAnalyzer.CaCoverage(en2))
                {
                    var pill = g.Status switch { CaGapStatus.Covered => "Low", CaGapStatus.ReportOnly => "Medium", _ => "High" };
                    sb.Append($"<tr><td>{E(g.Scenario)}</td><td><span class=\"pill {pill}\">{E(g.StatusText)}</span></td><td>{E(g.PoliciesText)}</td><td>{E(g.Why)}</td></tr>");
                }
                sb.Append("</tbody></table></div>");
            }
            if (en2.RegistrationRead || en2.AuthMethodsPolicyRead)
            {
                sb.Append($"<h2>Authentication methods</h2><div class=\"muted\">{E(EntraAnalyzer.AuthSummary(en2))}</div>");
                if (en2.AuthMethods.Count > 0)
                {
                    sb.Append("<div class=\"wrap\"><table><thead><tr><th>Method</th><th>State</th><th>For</th></tr></thead><tbody>");
                    foreach (var m in en2.AuthMethods) sb.Append($"<tr><td>{E(m.DisplayName)}</td><td>{(m.Enabled ? "On" : "Off")}</td><td>{E(m.TargetText)}</td></tr>");
                    sb.Append("</tbody></table></div>");
                }
                var admins = EntraRows.Registrations(r).Where(x => x.Roles.Length > 0).ToList();
                if (admins.Count > 0)
                {
                    sb.Append("<h3>Privileged role holders</h3><div class=\"wrap\"><table class=\"filter\"><thead><tr><th>Risk</th><th>User</th><th>Roles</th><th>MFA</th><th>Phishing-resistant</th><th>Methods</th></tr></thead><tbody>");
                    foreach (var x in admins)
                        sb.Append($"<tr><td>{(x.Risk is { } s ? $"<span class=\"pill {s}\">{s}</span>" : "")}</td><td>{E(x.UserText)}</td><td>{E(x.Roles)}</td><td>{(x.User.MfaCapable ? "Yes" : "No")}</td><td>{(x.User.PhishingResistant ? "Yes" : "No")}</td><td>{E(x.User.MethodsText)}</td></tr>");
                    sb.Append("</tbody></table></div>");
                }
            }
        }
        else if (r.EntraNotes() is { Count: > 0 } notes)
        {
            sb.Append("<h2>Entra roles</h2>");
            foreach (var n in notes) sb.Append($"<div class=\"note\">{E(n)}</div>");
        }
        sb.Append("""
<p class="muted">Generated by AzScope. A role given to a group counts for the people inside it where its members were read.</p>
<script>
const q=document.getElementById('q');q.addEventListener('input',()=>{const t=q.value.toLowerCase();for(const tr of document.querySelectorAll('#all tbody tr, table.filter tbody tr'))tr.style.display=tr.textContent.toLowerCase().includes(t)?'':'none';});
</script></main></body></html>
""");
        return sb.ToString();
    }
}

/// <summary>One Entra role assignment, flattened for the Access tab, CSV and the HTML report.</summary>
public sealed record EntraRow(EntraAssignment Assignment, string Principal, string PrincipalKind, string Role, bool Privileged, string Scope, string State,
    string Activation, Severity? Risk, string Why)
{
    public string RiskText => Risk?.ToString() ?? "";
    public int RiskRank => Risk is null ? -1 : (int)Risk;
    public string PortalUrl => EntraRows.RolesUrl;
}

/// <summary>One Conditional Access policy, flattened.</summary>
public sealed record CaRow(CaPolicy Policy, string State, string Users, string Apps, string Conditions, string Grant, Severity? Risk, string Why)
{
    public string RiskText => Risk?.ToString() ?? "";
    public int RiskRank => Risk is null ? -1 : (int)Risk;
    public string PortalUrl => EntraRows.PoliciesUrl;
}

public static class EntraRows
{
    /// <summary>Entra admin center pages. Opening them only views; nothing is changed.</summary>
    public const string RolesUrl = "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AllRolesBlade";
    public const string PoliciesUrl = "https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies";
    public const string AuthMethodsUrl = "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/AdminAuthMethods";
    public const string RegistrationUrl = "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/UserRegistrationDetails";

    private static Dictionary<string, List<Finding>> ByResource(AccessReport r) =>
        r.Findings.GroupBy(f => f.ResourceId, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

    public static List<EntraRow> Build(AccessReport r)
    {
        if (r.Entra is not { } e) return [];
        var by = ByResource(r);
        return e.Assignments.Select(a =>
        {
            var findings = (by.GetValueOrDefault(a.Id) ?? []).Concat(by.GetValueOrDefault($"entra-role-setting/{a.RoleDefinitionId}") ?? []).ToList();
            var setting = e.RoleSettings.FirstOrDefault(s => s.RoleDefinitionId.Equals(a.RoleDefinitionId, StringComparison.OrdinalIgnoreCase));
            return new EntraRow(a, EntraAnalyzer.Label(r, a), AccessAnalyzer.WithMembers(r, a.PrincipalId, EntraAnalyzer.KindLabel(r, a)), a.RoleName, e.IsPrivileged(a.RoleDefinitionId), a.ScopeText,
                StateText(a), setting is null ? "" : Activation(setting), findings.Count == 0 ? null : findings.Max(f => f.Severity), string.Join(" ", findings.Select(f => f.Title + ".")));
        }).OrderByDescending(x => x.RiskRank).ThenByDescending(x => x.Privileged).ThenBy(x => x.Role, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Principal, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Every user in the registration report, with the privileged Entra roles they hold or are eligible for, riskiest first.</summary>
    public static List<RegistrationRow> Registrations(AccessReport r)
    {
        if (r.Entra is not { } e || e.Registrations.Count == 0) return [];
        var roles = e.Assignments.Where(a => e.IsPrivileged(a.RoleDefinitionId))
            .GroupBy(a => a.PrincipalId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => string.Join(", ", g.Select(a => a.State == AssignmentState.Eligible ? $"{a.RoleName} (eligible)" : a.RoleName).Distinct().Order(StringComparer.OrdinalIgnoreCase)), StringComparer.OrdinalIgnoreCase);
        return e.Registrations.Select(u =>
        {
            var held = roles.GetValueOrDefault(u.Id) ?? "";
            var admin = held.Length > 0;
            Severity? risk = admin && !u.MfaCapable ? Severity.High
                : admin && u.OnlyWeakMethods ? Severity.Medium
                : admin && !u.PhishingResistant ? Severity.Low
                : !u.MfaCapable && !u.Guest ? Severity.Low : null;
            var why = risk is null ? "" : !u.MfaCapable ? "No MFA method registered." : u.OnlyWeakMethods ? "Only phone or email codes." : "No phishing-resistant method.";
            var text = u.DisplayName.Length > 0 && !u.DisplayName.Equals(u.UserPrincipalName, StringComparison.OrdinalIgnoreCase) ? $"{u.DisplayName} ({u.UserPrincipalName})" : u.UserPrincipalName.Length > 0 ? u.UserPrincipalName : u.Id;
            return new RegistrationRow(u, text, held, risk, why);
        }).OrderByDescending(x => x.Risk is { } s ? (int)s + 1 : 0).ThenByDescending(x => x.Roles.Length > 0).ThenBy(x => x.UserText, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static string StateText(EntraAssignment a) =>
        a.State == AssignmentState.Eligible ? $"PIM eligible{Until(a.EndsAt)}"
        : a.PimActivated ? $"Activated via PIM{Until(a.EndsAt)}"
        : a.EndsAt is { } end ? $"Active, until {end:dd MMM yyyy}" : "Active (permanent)";

    private static string Until(DateTimeOffset? d) => d is { } x ? $", until {x:dd MMM yyyy}" : "";

    /// <summary>What activating the role asks for, as PIM is set up.</summary>
    public static string Activation(EntraRoleSetting s)
    {
        var parts = new List<string>();
        parts.Add(s.RequiresMfa ? "MFA" : s.RequiresAuthContext ? "Auth context" : "No MFA");
        if (s.RequiresApproval) parts.Add("approval");
        if (s.RequiresJustification) parts.Add("justification");
        if (s.MaxActivation is { } m) parts.Add($"up to {EntraAnalyzer.Hours(m)}");
        return string.Join(", ", parts);
    }

    public static List<CaRow> Policies(AccessReport r)
    {
        if (r.Entra is not { } e) return [];
        var by = ByResource(r);
        return e.Policies.Select(p =>
        {
            var findings = by.GetValueOrDefault(p.Id) ?? [];
            return new CaRow(p, p.StateText, Users(r, p), Apps(p), Conditions(p), Grant(p), findings.Count == 0 ? null : findings.Max(f => f.Severity),
                string.Join(" ", findings.Select(f => f.Title + ".")));
        }).OrderBy(x => x.Policy.Enabled ? 0 : x.Policy.ReportOnly ? 1 : 2).ThenByDescending(x => x.RiskRank).ThenBy(x => x.Policy.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string Names(AccessReport r, IEnumerable<string> ids) =>
        string.Join(", ", ids.Select(id => id switch
        {
            "All" => "all users",
            "None" => "nobody",
            "GuestsOrExternalUsers" => "guests",
            _ => AccessAnalyzer.Label(r.Principal(id), null, id),
        }));

    public static string Users(AccessReport r, CaPolicy p)
    {
        var e = r.Entra!;
        var inc = new List<string>();
        if (p.IncludeUsers.Count > 0) inc.Add(Names(r, p.IncludeUsers));
        if (p.IncludeGroups.Count > 0) inc.Add("groups " + Names(r, p.IncludeGroups));
        if (p.IncludeRoles.Count > 0) inc.Add("roles " + string.Join(", ", p.IncludeRoles.Select(e.RoleName)));
        if (p.IncludesGuests && !p.IncludeUsers.Contains("GuestsOrExternalUsers")) inc.Add("guests");
        var exc = new List<string>();
        if (p.ExcludeUsers.Count > 0) exc.Add(Names(r, p.ExcludeUsers));
        if (p.ExcludeGroups.Count > 0) exc.Add("groups " + Names(r, p.ExcludeGroups));
        if (p.ExcludeRoles.Count > 0) exc.Add("roles " + string.Join(", ", p.ExcludeRoles.Select(e.RoleName)));
        if (p.ExcludesGuests && !p.ExcludeUsers.Contains("GuestsOrExternalUsers")) exc.Add("guests");
        var text = inc.Count == 0 ? "nobody" : string.Join("; ", inc);
        return exc.Count == 0 ? text : $"{text}; except {string.Join("; ", exc)}";
    }

    public static string Apps(CaPolicy p)
    {
        var text = p.AllApps ? "All apps" : p.IncludeApplications.Count > 0 ? $"{p.IncludeApplications.Count} app{(p.IncludeApplications.Count == 1 ? "" : "s")}"
            : p.UserActions.Count > 0 ? string.Join(", ", p.UserActions) : "No apps";
        return p.ExcludeApplications.Count > 0 ? $"{text}, except {p.ExcludeApplications.Count}" : text;
    }

    public static string Conditions(CaPolicy p)
    {
        var parts = new List<string>();
        if (p.ClientAppTypes.Count > 0 && !p.ClientAppTypes.Contains("all", StringComparer.OrdinalIgnoreCase)) parts.Add("clients: " + string.Join(", ", p.ClientAppTypes));
        if (p.IncludeLocations.Count > 0) parts.Add($"locations: {string.Join(", ", p.IncludeLocations)}{(p.ExcludeLocations.Count > 0 ? $" except {p.ExcludeLocations.Count}" : "")}");
        if (p.Platforms.Count > 0) parts.Add("platforms: " + string.Join(", ", p.Platforms));
        if (p.UserRisk.Count > 0) parts.Add("user risk: " + string.Join(", ", p.UserRisk));
        if (p.SignInRisk.Count > 0) parts.Add("sign-in risk: " + string.Join(", ", p.SignInRisk));
        return parts.Count == 0 ? "Any sign-in" : string.Join("; ", parts);
    }

    public static string Grant(CaPolicy p)
    {
        var controls = p.Grant.Select(g => g switch
        {
            "block" => "Block",
            "mfa" => "MFA",
            "compliantDevice" => "Compliant device",
            "domainJoinedDevice" => "Hybrid joined device",
            "approvedApplication" => "Approved app",
            "compliantApplication" => "App protection policy",
            "passwordChange" => "Password change",
            _ => g,
        }).ToList();
        if (p.AuthenticationStrength is { } s) controls.Add($"Strength: {s}");
        var text = controls.Count == 0 ? "No grant control" : string.Join(p.GrantOperator.Equals("AND", StringComparison.OrdinalIgnoreCase) ? " and " : " or ", controls);
        return p.Session.Count > 0 ? $"{text}; session: {string.Join(", ", p.Session)}" : text;
    }
}

public static class EntraCsv
{
    public static IEnumerable<(string Name, string Content)> All(AccessReport r)
    {
        if (r.Entra is null) yield break;
        yield return ("access-entra-roles.csv", Roles(r));
        yield return ("access-pim-settings.csv", Settings(r));
        yield return ("access-conditional-access.csv", Policies(r));
        if (r.Entra.AuditRead == true) yield return ("access-least-privilege.csv", LeastPrivilege(r));
        if (r.Entra.ConditionalAccessRead) yield return ("access-conditional-access-gaps.csv", CaGaps(r));
        if (r.Entra.RegistrationRead) yield return ("access-auth-methods-users.csv", Registrations(r));
        if (r.Entra.AuthMethodsPolicyRead) yield return ("access-auth-methods-policy.csv", AuthMethodPolicy(r));
    }

    /// <summary>Microsoft's baseline Conditional Access scenarios: covered, report-only, or a gap.</summary>
    public static string CaGaps(AccessReport r) =>
        Csv.Table(["Scenario", "Status", "Policies", "Why it matters"],
            r.Entra is { } e ? EntraAnalyzer.CaCoverage(e).Select(g => new[] { g.Scenario, g.StatusText, g.PoliciesText, g.Why }) : []);

    /// <summary>Each user's registered sign-in methods, privileged role holders first.</summary>
    public static string Registrations(AccessReport r) =>
        Csv.Table(["User", "User principal name", "User id", "Type", "Privileged role", "MFA capable", "Phishing-resistant", "Passwordless capable", "SSPR registered", "Methods", "Preferred method"],
            EntraRows.Registrations(r).Select(x => new[]
            {
                x.User.DisplayName, x.User.UserPrincipalName, x.User.Id, x.User.Guest ? "Guest" : "Member", x.Roles,
                x.User.MfaCapable ? "yes" : "no", x.User.PhishingResistant ? "yes" : "no", x.User.PasswordlessCapable ? "yes" : "no", x.User.SsprRegistered ? "yes" : "no",
                x.User.MethodsText, x.User.DefaultMethod ?? "",
            }));

    public static string AuthMethodPolicy(AccessReport r) =>
        Csv.Table(["Method", "Policy id", "State", "For", "Excluded groups"],
            (r.Entra?.AuthMethods ?? []).Select(m => new[] { m.DisplayName, m.Id, m.Enabled ? "On" : "Off", m.TargetText, m.ExcludeTargets.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) }));

    public static string LeastPrivilege(AccessReport r) =>
        Csv.Table(["Risk", "Principal", "Principal type", "Principal id", "Roles held", "Standing", "Changes", "Last change", "What they changed", "Would need", "Why (changes that need each role)", "Source", "Days", "Suggestion"],
            EntraLeastPrivilege.Review(r).Select(x => new[]
            {
                x.RiskText, x.Principal, x.PrincipalKind, x.PrincipalId, x.HeldRoles, x.Standing ? "yes" : "", x.Activity.Changes.ToString(System.Globalization.CultureInfo.InvariantCulture),
                x.Activity.LastChange is { } d ? d.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) : "",
                string.Join("; ", x.Activity.Activities.Select(a => $"{a.Activity} ({a.Count})")), x.NeededRoles, EntraLeastPrivilege.EvidenceText(r.Entra!, x.Activity),
                x.Activity.FromGraph ? PrincipalActivity.GraphSource : x.Activity.Source, r.Entra!.DaysFor(x.Activity).ToString(System.Globalization.CultureInfo.InvariantCulture), x.Suggestion,
            }));

    /// <summary>Every PIM-eligible assignment, Azure RBAC and Entra, in one table.</summary>
    /// <param name="entra">Null for both, true for Entra roles only, false for Azure resources only.</param>
    public static string Pim(AccessReport r, bool? entra = null) =>
        Csv.Table(["Where", "Risk", "Principal", "Principal type", "Principal id", "Role", "Scope", "State", "Activation", "Why flagged", "Assignment id"],
            AccessRows.Build(r).Where(x => entra != true && x.Assignment.State == AssignmentState.Eligible).Select(x => new[]
            {
                "Azure RBAC", x.RiskText, x.Principal, x.PrincipalKind, x.Assignment.PrincipalId, x.Role, x.Scope, x.State, "", x.Why, x.Assignment.Id,
            }).Concat(EntraRows.Build(r).Where(x => entra != false && x.Assignment.State == AssignmentState.Eligible).Select(x => new[]
            {
                "Entra ID", x.RiskText, x.Principal, x.PrincipalKind, x.Assignment.PrincipalId, x.Role, x.Scope, x.State, x.Activation, x.Why, x.Assignment.Id,
            })));

    public static string Roles(AccessReport r) =>
        Csv.Table(["Risk", "Principal", "Principal type", "Principal id", "Role", "Privileged", "Scope", "State", "Activation", "Why flagged", "Assignment id"],
            EntraRows.Build(r).Select(x => new[]
            {
                x.RiskText, x.Principal, x.PrincipalKind, x.Assignment.PrincipalId, x.Role, x.Privileged ? "yes" : "", x.Scope, x.State, x.Activation, x.Why, x.Assignment.Id,
            }));

    public static string Settings(AccessReport r) =>
        Csv.Table(["Role", "Role id", "Max activation", "MFA", "Auth context", "Justification", "Ticket", "Approval", "Permanent eligible allowed", "Permanent active allowed"],
            (r.Entra?.RoleSettings ?? []).Select(s => new[]
            {
                s.RoleName, s.RoleDefinitionId, s.MaxActivation is { } m ? EntraAnalyzer.Hours(m) : "", Yes(s.RequiresMfa), Yes(s.RequiresAuthContext), Yes(s.RequiresJustification),
                Yes(s.RequiresTicket), Yes(s.RequiresApproval), Yes(s.PermanentEligibleAllowed), Yes(s.PermanentActiveAllowed),
            }));

    public static string Policies(AccessReport r) =>
        Csv.Table(["Risk", "Policy", "State", "Users", "Apps", "Conditions", "Grant", "Why flagged", "Policy id"],
            EntraRows.Policies(r).Select(x => new[] { x.RiskText, x.Policy.DisplayName, x.State, x.Users, x.Apps, x.Conditions, x.Grant, x.Why, x.Policy.Id }));

    private static string Yes(bool b) => b ? "yes" : "no";
}

/// <summary>One user's registered sign-in methods, for the Authentication methods view.</summary>
public sealed record RegistrationRow(UserRegistration User, string UserText, string Roles, Severity? Risk, string Why)
{
    public string RiskText => Risk?.ToString() ?? "";
    public string TypeText => User.Guest ? "Guest" : "Member";
    public string MfaText => User.MfaCapable ? "Yes" : "No";
    public string PhishingResistantText => User.PhishingResistant ? "Yes" : "No";
    public string PasswordlessText => User.PasswordlessCapable ? "Yes" : "No";
}
