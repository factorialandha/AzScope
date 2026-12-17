using System.Globalization;
using System.Security;
using System.Text;
using AzScope.Core.Analysis;
using AzScope.Core.Layout;
using AzScope.Core.Model;

namespace AzScope.Core.Export;

public sealed class ExportRequest
{
    public string? Vsdx { get; set; }
    public string? Drawio { get; set; }
    public string? Svg { get; set; }
    public string? Html { get; set; }
    public string? CsvFolder { get; set; }
    /// <summary>Guardrail rule ids turned off; guardrails.csv leaves them out.</summary>
    public IReadOnlyCollection<string> GuardrailsOff { get; set; } = [];
}

public static class RoleDefinition
{
    /// <summary>The optional "Network Effective State Reader" custom role (R-RBAC-3).</summary>
    public static string Json
    {
        get
        {
            using var s = typeof(RoleDefinition).Assembly.GetManifestResourceStream("roles/network-effective-state-reader.json")!;
            using var r = new StreamReader(s);
            return r.ReadToEnd();
        }
    }
}

public static class Exporter
{
    public static async Task WriteAsync(Snapshot snap, ExportRequest req, Action<string>? log = null)
    {
        if (req.Vsdx is not null) { VsdxExporter.Write(snap, req.Vsdx); log?.Invoke($"Visio: {req.Vsdx}"); }
        if (req.Drawio is not null) { await File.WriteAllTextAsync(req.Drawio, DrawioExporter.Render(snap)); log?.Invoke($"draw.io: {req.Drawio}"); }
        if (req.Svg is not null) { await File.WriteAllTextAsync(req.Svg, SvgExporter.Render(DiagramLayout.Build(snap))); log?.Invoke($"SVG: {req.Svg}"); }
        if (req.Html is not null) { await File.WriteAllTextAsync(req.Html, HtmlReport.Render(snap)); log?.Invoke($"Interactive HTML: {req.Html}"); }
        if (req.CsvFolder is not null)
        {
            Directory.CreateDirectory(req.CsvFolder);
            foreach (var (name, content) in Csv.All(snap, req.GuardrailsOff))
                await File.WriteAllTextAsync(Path.Combine(req.CsvFolder, name), content, new UTF8Encoding(true));
            log?.Invoke($"CSV: {req.CsvFolder}");
        }
    }
}

public static class Csv
{
    public static IEnumerable<(string Name, string Content)> All(Snapshot s, IReadOnlyCollection<string>? guardrailsOff = null)
    {
        yield return ("egress.csv", Egress(s));
        yield return ("routes.csv", Routes(s));
        yield return ("firewall-rules.csv", FirewallRulesCsv(s));
        yield return ("findings.csv", Findings(s));
        yield return ("internet-exposure.csv", Exposure(s));
        yield return ("guardrails.csv", Guardrails(s, guardrailsOff));
        yield return ("orphans.csv", Orphans(s));
        yield return ("ip-usage.csv", IpUsage(s));
    }

    public static string IpUsage(Snapshot s)
    {
        var planner = new IpPlanner(new NetworkIndex(s.Inventory));
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        return Table(["Subscription", "VNet", "Subnet", "Prefix", "Usable", "Used", "Free", "Percent used", "Counted from"],
            planner.Usage().Select(u => new[]
            {
                u.SubscriptionName, u.Vnet, u.Subnet, u.Prefix, u.Usable.ToString(inv), u.Used.ToString(inv), u.Free.ToString(inv),
                u.Percent.ToString("0.0", inv), u.Evidence == Evidence.Confirmed ? "Azure's IP configurations" : "NICs in the snapshot",
            }));
    }

    public static string Orphans(Snapshot s) =>
        Table(["Kind", "Name", "Subscription", "Approx. list price USD/month (before discounts)", "Why", "Resource id"],
            new OrphanFinder(new NetworkIndex(s.Inventory)).Run().Select(o => new[]
            {
                o.Kind.ToString(), o.Name, o.SubscriptionName, o.MonthlyUsd.ToString("0.00", System.Globalization.CultureInfo.InvariantCulture), o.Why, o.ResourceId,
            }));

    /// <summary>One row per failing resource, plus one row per passing or n/a cell. Rules turned off are left out.</summary>
    public static string Guardrails(Snapshot s, IEnumerable<string>? off = null) =>
        Table(["Rule id", "Rule", "Subscription", "Status", "Resource", "What fails", "Why it matters", "Evidence", "Note", "Azure Policy"],
            new GuardrailEvaluator(new NetworkIndex(s.Inventory)).Run(s.Paths, off).Enabled.SelectMany(r => r.Cells.SelectMany(c => c.Failures.Count == 0
                ? [new[] { r.Rule.Id, r.Rule.Title, c.SubscriptionName, StatusText(c.Status), "", "", "", "", c.Note, c.Policy ?? "" }]
                : c.Failures.Select(f => new[] { r.Rule.Id, r.Rule.Title, c.SubscriptionName, "Fail", f.Resource, f.What, f.Why, f.Evidence?.ToString() ?? "Configuration", c.Note, c.Policy ?? "" }))));

    public static string StatusText(GuardrailStatus st) => st switch { GuardrailStatus.Pass => "Pass", GuardrailStatus.Fail => "Fail", _ => "n/a" };

    public static string Exposure(Snapshot s) =>
        Table(["Risk", "Kind", "Entry point", "Public address", "Reaches", "Target prefix", "Ports", "In front", "NSG inbound", "Evidence", "Unfiltered", "Why", "Defender for Cloud"],
            new ExposureAnalyzer(new NetworkIndex(s.Inventory)).Run().Select(e => new[]
            {
                e.Risk.ToString(), e.Kind.ToString(), e.Entry, e.PublicIp, e.Target, e.TargetPrefix, e.Ports, e.InFront, e.NsgRule,
                e.Evidence.ToString(), e.Unfiltered ? "yes" : "", e.Why, e.DefenderText,
            }));

    public static string Egress(Snapshot s)
    {
        var index = new NetworkIndex(s.Inventory);
        return Table(["Subscription", "VNet", "Subnet", "Prefix", "Internet path", "Internet class", "Next hop", "NSG verdict", "On-premises path", "On-premises class", "Policy check", "Verified"],
            s.Paths.Select(p => new[]
            {
                index.SubscriptionName(p.SubscriptionId), ResourceIds.NameOf(p.VnetId), p.SubnetName, p.Prefix,
                p.InternetPath.Summary, p.Internet.ToString(), NextHop(p.InternetPath.DecidingRoute), p.InternetPath.NsgVerdict ?? "",
                p.OnPremisesPath.Summary, p.OnPremises.ToString(), p.PolicyNote, p.Verified ? "effective routes" : "computed",
            }));
    }

    public static string Routes(Snapshot s) =>
        Table(["Subnet", "Source", "Prefix", "Next hop type", "Next hop IP", "State", "Route", "Note"],
            s.Paths.SelectMany(p => p.RouteTable.Select(r => new[] { p.SubnetName, r.Source, r.AddressPrefix, r.NextHopType, r.NextHopIp ?? "", r.State, r.RouteName ?? "", r.Note ?? "" })));

    public static string FirewallRulesCsv(Snapshot s)
    {
        var index = new NetworkIndex(s.Inventory);
        var fr = new FirewallRules(index);
        return Table(["Firewall", "Order", "Policy", "Inherited", "Group", "Group priority", "Collection", "Collection priority", "Action", "Rule", "Type", "Sources", "Destinations", "Ports", "Protocols", "Translated"],
            s.Inventory.Firewalls.SelectMany(f => fr.Flatten(f).Select(r => new[]
            {
                f.Name, r.Order.ToString(CultureInfo.InvariantCulture), r.PolicyName, r.Inherited ? "yes" : "", r.GroupName, r.GroupPriority.ToString(CultureInfo.InvariantCulture),
                r.CollectionName, r.CollectionPriority.ToString(CultureInfo.InvariantCulture), r.Action, r.Rule.Name, r.Rule.RuleType,
                string.Join(" ", r.Sources), string.Join(" ", r.Destinations), string.Join(" ", r.Rule.DestinationPorts), string.Join(" ", r.Rule.Protocols),
                r.Rule.TranslatedAddress is null ? "" : $"{r.Rule.TranslatedAddress}:{r.Rule.TranslatedPort}",
            })));
    }

    public static string Findings(Snapshot s) =>
        Table(["Severity", "Code", "Finding", "Detail", "Resource id"], s.Findings.Select(f => new[] { f.Severity.ToString(), f.Code, f.Title, f.Detail, f.ResourceId }));

    public static string NextHop(ComputedRoute? r) => r is null ? "" : $"{r.NextHopType}{(r.NextHopIp is null ? "" : " " + r.NextHopIp)}";

    public static string Table(string[] header, IEnumerable<string[]> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(",", header.Select(Q)));
        foreach (var r in rows) sb.AppendLine(string.Join(",", r.Select(Q)));
        return sb.ToString();
    }

    private static string Q(string v)
    {
        // Neutralise spreadsheet formulas in exported text. A leading tab or carriage return also starts one in some
        // spreadsheet apps (OWASP CSV injection guidance).
        if (v.Length > 0 && "=+-@\t\r".Contains(v[0]) && !IpPrefix.TryParse(v, out _)) v = "'" + v;
        return v.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? $"\"{v.Replace("\"", "\"\"")}\"" : v;
    }
}
