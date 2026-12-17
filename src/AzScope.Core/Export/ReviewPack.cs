using System.IO.Compression;
using System.Text;
using AzScope.Core.Analysis;
using AzScope.Core.Model;

namespace AzScope.Core.Export;

public sealed class ReviewPackOptions
{
    /// <summary>Replace names and IP addresses with consistent stand-ins before writing anything (<see cref="SnapshotRedactor"/>).</summary>
    public bool Redact { get; set; }
    public IReadOnlyCollection<string> GuardrailsOff { get; set; } = [];
    /// <summary>For tests: a fixed redaction key, so the output is repeatable.</summary>
    public byte[]? RedactionKey { get; set; }
}

/// <summary>
/// F9 Design-review pack: one zip with the interactive HTML, Visio, draw.io and SVG diagrams, every CSV table and a
/// summary of findings, guardrails, exposure, orphans and overlaps. Optionally redacted for sharing outside the team.
/// The snapshot itself is never included, so the pack holds nothing the exports don't already show.
/// </summary>
public static class ReviewPack
{
    public static async Task<string> WriteAsync(Snapshot snap, string zipPath, ReviewPackOptions? options = null, Action<string>? log = null)
    {
        options ??= new();
        var s = options.Redact ? new SnapshotRedactor(options.RedactionKey).Redact(snap) : snap;
        var dir = Directory.CreateTempSubdirectory("azscope-pack-");
        try
        {
            await Exporter.WriteAsync(s, new ExportRequest
            {
                Html = Path.Combine(dir.FullName, "diagram.html"),
                Vsdx = Path.Combine(dir.FullName, "diagram.vsdx"),
                Drawio = Path.Combine(dir.FullName, "diagram.drawio"),
                Svg = Path.Combine(dir.FullName, "diagram.svg"),
                CsvFolder = Path.Combine(dir.FullName, "csv"),
                GuardrailsOff = options.GuardrailsOff,
            });
            await File.WriteAllTextAsync(Path.Combine(dir.FullName, "summary.md"), Summary(s, options), new UTF8Encoding(false));
            if (File.Exists(zipPath)) File.Delete(zipPath);
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(zipPath))!);
            ZipFile.CreateFromDirectory(dir.FullName, zipPath, CompressionLevel.Optimal, includeBaseDirectory: false);
            log?.Invoke($"Review pack{(options.Redact ? " (redacted)" : "")}: {zipPath}");
            return zipPath;
        }
        finally
        {
            try { dir.Delete(recursive: true); } catch { /* temp folder clean-up is best effort */ }
        }
    }

    /// <summary>The pack's summary.md: scope, findings by severity, guardrails, exposure, orphans and overlaps.</summary>
    public static string Summary(Snapshot s, ReviewPackOptions? options = null)
    {
        options ??= new();
        var index = new NetworkIndex(s.Inventory);
        var sb = new StringBuilder();
        var subs = s.Inventory.Subscriptions;
        sb.AppendLine("# Network design review");
        sb.AppendLine();
        sb.AppendLine($"Snapshot taken {s.Meta.TakenAt:yyyy-MM-dd HH:mm} UTC · {subs.Count} subscription{(subs.Count == 1 ? "" : "s")} · {s.Inventory.VirtualNetworks.Count} VNets · {s.Paths.Count} subnets");
        if (s.Meta.Redacted)
        {
            sb.AppendLine().AppendLine($"> **{SnapshotMeta.RedactedLabel}.** Subscription, tenant, resource group and resource names, the scanning user, FQDNs and IP addresses are replaced consistently, so the shape and the findings match the real estate but the identifiers don't.");
            sb.AppendLine(">").AppendLine("> Kept as they are, because the analysis needs them or they identify no one: Azure locations and SKUs, Azure service tags, ports and protocols, Azure-owned addresses (168.63.129.16, 169.254.0.0/16, 0.0.0.0/0), the heads of private ranges (10/8, 172.16/12, 192.168/16, 100.64/10) and the first octet of other addresses, reserved subnet names (GatewaySubnet and the like), default NSG rule names, the privatelink zone names Azure defines (privatelink.blob.core.windows.net and the like; a custom zone is renamed), and the ExpressRoute provider and peering location.");
            sb.AppendLine(">").AppendLine("> Scan warnings keep their wording, but anything they quoted from Azure (error messages, sign-in errors, request paths) is left out.");
        }
        sb.AppendLine().AppendLine("Everything here was read from the snapshot. Nothing was sent to or changed in Azure.");

        sb.AppendLine().AppendLine("## Findings");
        var bySeverity = s.Findings.GroupBy(f => f.Severity).OrderByDescending(g => g.Key).ToList();
        if (bySeverity.Count == 0) sb.AppendLine().AppendLine("No findings.");
        else
        {
            sb.AppendLine().AppendLine(string.Join(" · ", bySeverity.Select(g => $"{g.Count()} {g.Key}")));
            sb.AppendLine();
            foreach (var f in s.Findings.OrderByDescending(f => f.Severity).Take(15))
                sb.AppendLine($"- **{f.Severity}** {f.Title}{(f.Inferred && !f.Title.Contains("(inferred)") ? " (inferred)" : "")}");
            if (s.Findings.Count > 15) sb.AppendLine($"- … and {s.Findings.Count - 15} more in csv/findings.csv");
        }

        var guard = new GuardrailEvaluator(index).Run(s.Paths, options.GuardrailsOff);
        sb.AppendLine().AppendLine("## Guardrails").AppendLine().AppendLine(guard.Summary).AppendLine();
        foreach (var r in guard.Enabled.Where(r => r.Failing))
            foreach (var c in r.Cells.Where(c => c.Status == GuardrailStatus.Fail))
                foreach (var f in c.Failures)
                    sb.AppendLine($"- {r.Rule.Title}, {c.SubscriptionName}: {f.Resource}, {f.What}");

        var exposure = new ExposureAnalyzer(index).Run();
        sb.AppendLine().AppendLine("## Internet exposure").AppendLine().AppendLine(ExposureAnalyzer.Summary(exposure)).AppendLine();
        foreach (var e in exposure.Where(e => e.Risk >= ExposureRisk.Medium).Take(10))
            sb.AppendLine($"- **{e.Risk}** {e.Entry} → {e.Target}, ports {e.Ports}, in front: {e.InFront}");

        var orphans = new OrphanFinder(index).Run();
        sb.AppendLine().AppendLine("## Unused resources").AppendLine().AppendLine(OrphanFinder.Summary(orphans));
        if (orphans.Any(o => o.MonthlyUsd > 0)) sb.AppendLine().AppendLine(OrphanFinder.PriceNote);

        var overlaps = new IpPlanner(index).Overlaps();
        sb.AppendLine().AppendLine("## Address overlaps").AppendLine();
        if (overlaps.Count == 0) sb.AppendLine("No overlapping ranges.");
        foreach (var o in overlaps) sb.AppendLine($"- {o.A} {o.APrefix} and {o.B} {o.BPrefix}{(o.Breaks ? " (breaks routing today)" : "")}");

        sb.AppendLine().AppendLine("## In this pack").AppendLine();
        sb.AppendLine("- `diagram.html`: the interactive diagram, one file that opens offline");
        sb.AppendLine("- `diagram.vsdx`, `diagram.drawio`, `diagram.svg`: the same diagram for Visio, draw.io and documents");
        sb.AppendLine("- `csv/`: every table (egress, routes, firewall rules, findings, exposure, guardrails, orphans, IP use)");
        return sb.ToString();
    }
}
