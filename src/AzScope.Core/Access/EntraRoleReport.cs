using System.Globalization;
using System.Net;
using System.Text;
using AzScope.Core.Model;

namespace AzScope.Core.Access;

/// <summary>Where a person stands in the role report, most worth acting on first.</summary>
public enum RoleReportStatus { CanReduce, Unused, Incomplete, NotRead, Matches, NotReviewed }

/// <summary>One Entra role a person holds: how they hold it, and where it applies.</summary>
public sealed record RoleReportHeld(string RoleId, string Role, bool Privileged, bool Standing, string How);

/// <summary>One person in the role report: the Entra roles they hold and the smallest ones that cover what they did.</summary>
/// <param name="Minimum">The minimum roles, or empty when there is none to name; <see cref="MinimumNote"/> then says why.</param>
public sealed record RoleReportRow(
    string PrincipalId, string Person, string Kind, List<RoleReportHeld> Held, List<string> Minimum, string MinimumNote,
    RoleReportStatus Status, Severity? Risk, string Explanation, string Window, List<EvidenceLine> Evidence)
{
    public string StatusText => Status switch
    {
        RoleReportStatus.CanReduce => "Can be reduced",
        RoleReportStatus.Unused => "Not used",
        RoleReportStatus.Matches => "No change suggested",
        RoleReportStatus.Incomplete => "Check by hand",
        RoleReportStatus.NotRead => "Not read yet",
        _ => "Not reviewed",
    };
}

/// <summary>
/// The Entra role report: every user with an Entra role, the roles they hold, and the minimum role their changes in the
/// audit log needed. One self-contained HTML file that opens offline and prints to PDF. Built from the open identity
/// snapshot only, with the same review as the Users view (<see cref="EntraLeastPrivilege.Review"/>).
/// </summary>
public static class EntraRoleReport
{
    public static List<RoleReportRow> Rows(AccessReport r)
    {
        if (r.Entra is not { RolesRead: true } e) return [];
        var review = EntraLeastPrivilege.Review(r, includeUnread: true).ToDictionary(x => x.PrincipalId, StringComparer.OrdinalIgnoreCase);
        var rows = new List<RoleReportRow>();
        foreach (var (id, heldVia) in EntraLeastPrivilege.Holders(r, e, _ => true))
        {
            var direct = heldVia.FirstOrDefault(h => h.ViaGroupId is null)?.Assignment;
            var p = r.Principal(id);
            string who, kind;
            if (direct is not null)
            {
                // Groups and apps aren't people, and a deleted account can't use its role. An unknown kind stays in: the directory may not have been readable.
                if (p is { Found: false } || EntraAnalyzer.KindOf(r, direct) is PrincipalKind.Group or PrincipalKind.ServicePrincipal or PrincipalKind.ManagedIdentity) continue;
                who = EntraAnalyzer.Label(r, direct);
                kind = EntraAnalyzer.KindLabel(r, direct);
            }
            else
            {
                var m = heldVia.First(h => h.Member is not null).Member!;
                who = AccessAnalyzer.Label(p ?? new DirectoryPrincipal { Id = m.Id, DisplayName = m.DisplayName, UserPrincipalName = m.UserPrincipalName }, null, id);
                kind = m.Guest ? "Guest user" : "User";
            }
            if (p?.Enabled == false) kind += ", disabled";

            var held = heldVia.Select(h => new RoleReportHeld(h.Assignment.RoleDefinitionId, e.RoleName(h.Assignment.RoleDefinitionId), e.IsPrivileged(h.Assignment.RoleDefinitionId), h.Standing, How(h)))
                .Distinct().OrderByDescending(h => h.Privileged).ThenByDescending(h => h.Standing).ThenBy(h => h.Role, StringComparer.OrdinalIgnoreCase).ToList();
            rows.Add(Assess(e, id, who, kind, held, review.GetValueOrDefault(id)));
        }
        return rows.OrderBy(x => x.Status).ThenByDescending(x => x.Risk is { } s ? (int)s : -1).ThenBy(x => x.Person, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string How(HeldRole h)
    {
        var a = h.Assignment;
        var parts = new List<string> { h.Eligible ? "eligible" : a.PimActivated ? "activated through PIM" : "permanent" };
        if (!h.Eligible && !a.PimActivated && a.EndsAt is { } end) parts[0] = $"active until {Date(end)}";
        if (h.ViaGroup is { } g) parts.Add($"via {g}");
        if (a.ScopeText != "Directory") parts.Add(a.ScopeText);
        return string.Join(", ", parts);
    }

    private static RoleReportRow Assess(EntraReport e, string id, string who, string kind, List<RoleReportHeld> held, LeastPrivilegeRow? x)
    {
        RoleReportRow Row(RoleReportStatus status, List<string> minimum, string note, string why, string window = "", List<EvidenceLine>? evidence = null) =>
            new(id, who, kind, held, minimum, note, status, x?.Risk, why, window, evidence ?? []);

        if (x is null)
            return !held.Any(h => h.Privileged)
                ? Row(RoleReportStatus.NotReviewed, [], "Not reviewed", "They hold no role that Microsoft marks as privileged, so their audit log isn't read.")
                : e.AuditRead == false
                    ? Row(RoleReportStatus.NotRead, [], "Unknown", "The directory audit log couldn't be read, so what they use isn't known.")
                    : Row(RoleReportStatus.NotRead, [], "Unknown", "What they changed wasn't read.");
        if (!x.Read) return Row(RoleReportStatus.NotRead, [], "Not read yet", "Their audit log hasn't been read. In Entra > Users, select them or choose Read everyone listed, then save the report again.");

        var needed = x.NeededRoleIds.Select(e.RoleName).ToList();
        var window = e.WindowTextFor(x.Activity);
        var evidence = EntraLeastPrivilege.EvidenceLines(e, x.Activity);
        // A partial read, or a change no single role covers: the roles found are only a lower bound.
        if (x.Activity.Truncated || x.Unmapped.Count > 0)
            return Row(RoleReportStatus.Incomplete, needed, needed.Count == 0 ? "Can't be told" : x.Activity.Truncated ? "At least this: the log was only partly read" : "At least this: some changes don't map to a role", x.Suggestion, window, evidence);
        if (needed.Count == 0)
            // Unused but permanent and not flagged is a break-glass account, as it should be. An unused eligibility is a question to ask.
            return Row(x.Code == "LP-UNUSED" ? RoleReportStatus.Unused : x.Standing ? RoleReportStatus.Matches : RoleReportStatus.Incomplete, [],
                x.Activity.Changes == 0 ? "No role used" : "No admin role needed", x.Suggestion, window, evidence);
        return Row(x.Code == "LP-REDUCE" ? RoleReportStatus.CanReduce : RoleReportStatus.Matches, needed, "", x.Suggestion, window, evidence);
    }

    /// <summary>Who the report can't show as people: groups whose members weren't read. Empty when there are none.</summary>
    private static List<string> UnreadGroups(AccessReport r, EntraReport e) =>
        e.Assignments.Where(a => EntraAnalyzer.KindOf(r, a) == PrincipalKind.Group && r.Principal(a.PrincipalId) is not { Found: false } && !r.MembersRead(a.PrincipalId))
            .Select(a => $"{EntraAnalyzer.Label(r, a)} ({e.RoleName(a.RoleDefinitionId)})").Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();

    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
    private static string Date(DateTimeOffset d) => d.ToString("dd MMM yyyy", CultureInfo.InvariantCulture);
    private static string Css(RoleReportStatus s) => s switch
    {
        RoleReportStatus.CanReduce or RoleReportStatus.Unused => "warn",
        RoleReportStatus.Matches => "ok",
        _ => "plain",
    };

    public static string Render(AccessReport r)
    {
        var rows = Rows(r);
        var e = r.Entra;
        var tenant = e?.TenantName is { Length: > 0 } n ? n : e?.TenantId ?? "";
        var at = r.EntraScannedAt ?? r.CollectedAt;
        var sb = new StringBuilder();
        sb.Append("""
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Entra role report</title>
<style>
:root{--bg:#f6f7f9;--panel:#fff;--text:#1b1f24;--muted:#5b6470;--border:#d9dde3;--warn:#8a5200;--warnsoft:#fff3da;--ok:#1a7f37;--oksoft:#e3f4e8;--plain:#eceff3}
@media screen and (prefers-color-scheme:dark){:root{--bg:#14171b;--panel:#1c2026;--text:#e6e9ed;--muted:#9aa3ad;--border:#2e343c;--warn:#f0b35a;--warnsoft:#3a2d17;--ok:#6fd08c;--oksoft:#18301f;--plain:#2a3038}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 "Segoe UI",system-ui,sans-serif}
main{max-width:1200px;margin:0 auto;padding:32px 20px}h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 4px}h3{font-size:15px;margin:0}
p{margin:0 0 8px}.muted{color:var(--muted)}.small{font-size:12px}
.note{background:var(--warnsoft);border:1px solid var(--border);border-radius:6px;padding:8px 12px;margin:12px 0}
.totals{display:flex;flex-wrap:wrap;gap:12px 36px;margin:20px 0 24px;padding:0}.totals div{display:flex;flex-direction:column-reverse}
.totals dt{color:var(--muted)}.totals dd{margin:0;font-size:26px;font-weight:600;line-height:1.2}
.wrap{overflow-x:auto;background:var(--panel);border:1px solid var(--border);border-radius:8px}
table{border-collapse:collapse;width:100%}th,td{padding:9px 12px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{font-weight:600;white-space:nowrap}tbody tr:last-child td{border-bottom:0}td.n{text-align:right;white-space:nowrap}th.n{text-align:right}
.people td:nth-child(1){width:27%;overflow-wrap:anywhere}.people td:nth-child(2){width:35%}.people td:nth-child(3){width:23%}
@media screen{.people{min-width:760px}}
.role+.role{margin-top:6px}.min{font-weight:600}
.pill{display:inline-block;padding:1px 9px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap;background:var(--plain)}
.pill.warn{background:var(--warnsoft);color:var(--warn)}.pill.ok{background:var(--oksoft);color:var(--ok)}
.person{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px;margin:12px 0}
.person header{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:center;margin-bottom:6px}.person h3{overflow-wrap:anywhere}
.person table{margin-top:8px;table-layout:fixed}.person th:nth-child(1){width:34%}.person th:nth-child(3){width:80px}.person th:nth-child(4){width:120px}.person th,.person td{padding:5px 12px 5px 0}
input[type=search]{width:min(420px,100%);padding:7px 10px;border:1px solid var(--border);border-radius:6px;background:var(--panel);color:var(--text);font:inherit;margin:8px 0}
@page{size:A4 landscape;margin:12mm}
@media print{body{background:#fff;font-size:11px;-webkit-print-color-adjust:exact;print-color-adjust:exact}main{max-width:none;padding:0}input{display:none}.wrap{overflow:visible}
thead{display:table-header-group}tr,.person header{break-inside:avoid}h2,h3,.person header{break-after:avoid}}
</style></head><body><main>
""");
        sb.Append($"<h1>Entra role report</h1><p class=\"muted\">{(tenant.Length > 0 ? E(tenant) + ". " : "")}Read {Date(at)} by {E(r.CollectedBy)}. Read-only: nothing was changed.</p>");
        if (e is not { RolesRead: true })
        {
            sb.Append($"<div class=\"note\">{E(e?.RolesNote ?? "Entra roles weren't read, so there is nothing to report. Scan Entra first.")}</div></main></body></html>");
            return sb.ToString();
        }

        int Count(RoleReportStatus s) => rows.Count(x => x.Status == s);
        sb.Append("<dl class=\"totals\">");
        void Total(string label, int value) => sb.Append($"<div><dt>{label}</dt><dd>{value.ToString("N0", CultureInfo.InvariantCulture)}</dd></div>");
        Total("users with an Entra role", rows.Count);
        Total("hold a privileged role permanently", rows.Count(x => x.Held.Any(h => h.Privileged && h.Standing)));
        Total("can be reduced", Count(RoleReportStatus.CanReduce));
        Total("didn't use their role", Count(RoleReportStatus.Unused));
        if (Count(RoleReportStatus.NotRead) is > 0 and var unread) Total("not read yet", unread);
        sb.Append("</dl>");

        sb.Append("<p>The minimum role is the smallest built-in role that covers every directory change the person made in the audit log. The log doesn't record what they only looked at, or work done outside Entra, such as in Exchange or Intune. Only roles Microsoft marks as privileged are reviewed. Check with the person before changing a role.</p>");
        if (e.AuditRead == false) sb.Append($"<div class=\"note\">{E(e.AuditNote ?? "The directory audit log couldn't be read, so no minimum role is shown.")}</div>");
        if (!e.PimRead) sb.Append($"<div class=\"note\">People who are only PIM-eligible for a role aren't listed: eligibility wasn't read. {E(e.PimNote)}</div>");
        if (!r.DirectoryRead) sb.Append($"<div class=\"note\">{E(r.DirectoryNote ?? "The directory couldn't be read, so some people show by id.")}</div>");
        if (UnreadGroups(r, e) is { Count: > 0 } groups) sb.Append($"<div class=\"note\">These groups hold a role, but their members weren't read, so the people in them aren't listed: {E(string.Join(", ", groups))}.</div>");

        sb.Append("<h2>Roles held and minimum role</h2>");
        if (rows.Count == 0) sb.Append("<p class=\"muted\">No user holds an Entra role.</p>");
        else
        {
            sb.Append("<input type=\"search\" id=\"q\" placeholder=\"Search person or role\" aria-label=\"Search people and roles\">");
            sb.Append("<div class=\"wrap\"><table class=\"people\"><thead><tr><th>User</th><th>Roles held</th><th>Minimum role required</th><th>Result</th></tr></thead><tbody>");
            foreach (var x in rows)
            {
                sb.Append($"<tr class=\"find\"><td><strong>{E(x.Person)}</strong><div class=\"muted small\">{E(x.Kind)}</div></td><td>");
                foreach (var h in x.Held) sb.Append($"<div class=\"role\">{E(h.Role)}<div class=\"muted small\">{E(h.Privileged ? $"Privileged, {h.How}" : char.ToUpperInvariant(h.How[0]) + h.How[1..])}</div></div>");
                sb.Append("</td><td>");
                foreach (var m in x.Minimum) sb.Append($"<div class=\"min\">{E(m)}</div>");
                if (x.MinimumNote.Length > 0) sb.Append($"<div class=\"muted{(x.Minimum.Count > 0 ? " small" : "")}\">{E(x.MinimumNote)}</div>");
                sb.Append($"</td><td><span class=\"pill {Css(x.Status)}\">{E(x.StatusText)}</span></td></tr>");
            }
            sb.Append("</tbody></table></div>");
        }

        // The reasons, for everyone whose log was read. The rest have nothing to show beyond the table.
        var reasons = rows.Where(x => x.Window.Length > 0).ToList();
        if (reasons.Count > 0)
        {
            sb.Append("<h2>Why, person by person</h2><p class=\"muted\">What each person changed, and the role each change needs.</p>");
            foreach (var x in reasons)
            {
                sb.Append($"<section class=\"person find\"><header><h3>{E(x.Person)}</h3><span class=\"pill {Css(x.Status)}\">{E(x.StatusText)}</span></header><p>{E(x.Explanation)}</p>");
                if (x.Evidence.Count > 0)
                {
                    sb.Append("<table><thead><tr><th>Role needed</th><th>Change</th><th class=\"n\">Times</th><th class=\"n\">Last</th></tr></thead><tbody>");
                    foreach (var l in x.Evidence) sb.Append($"<tr><td>{E(l.Role)}</td><td>{E(l.Change)}</td><td class=\"n\">{E(l.Count)}</td><td class=\"n\">{(l.Last is { } d ? Date(d) : "")}</td></tr>");
                    sb.Append("</tbody></table>");
                }
                sb.Append($"<p class=\"muted small\">Audit log for {E(x.Window)}.</p></section>");
            }
        }
        sb.Append("""
<p class="muted small">Generated by AzScope. This file holds people's names and roles, so store it with care.</p>
<script>
const q=document.getElementById('q');q?.addEventListener('input',()=>{const t=q.value.toLowerCase();for(const x of document.querySelectorAll('.find'))x.style.display=x.textContent.toLowerCase().includes(t)?'':'none';});
</script></main></body></html>
""");
        return sb.ToString();
    }
}
