using System.Security;
using System.Text;
using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Layout;
using AzScope.Core.Model;

namespace AzScope.Core.Export;

/// <summary>
/// The interactive HTML export: one self-contained file (inline CSS, JS and SVG with embedded icons, no
/// external URLs) with the app's diagram layout, layer toggles, click-to-trace, pan and zoom, and tabs for
/// egress, findings, firewall rules and scope. It follows the system light or dark setting and prints cleanly.
/// </summary>
public static class HtmlReport
{
    private static string E(string? x) => SecurityElement.Escape(x ?? "") ?? "";

    public static string Render(Snapshot s)
    {
        var index = new NetworkIndex(s.Inventory);
        var diagram = DiagramLayout.Build(s);
        var drawn = diagram.Shapes.Where(x => x.Kind == ShapeKind.Subnet).Select(x => x.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        // VMs are drawn under their NIC's key, so a VM finding links to the shape that stands for it.
        var drawnVms = diagram.Shapes.Where(x => x.Kind is ShapeKind.ExposedNic or ShapeKind.Workload && x.ResourceId is not null && !DiagramLayout.IsGroupId(x.Id))
            .GroupBy(x => x.ResourceId!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First().Id, StringComparer.OrdinalIgnoreCase);
        var meta = s.Meta;
        var scope = meta.Scope.Describe(s.Inventory.Subscriptions.Count);
        var sb = new StringBuilder();

        sb.Append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.Append($"<meta name=\"generator\" content=\"AzScope {E(meta.ToolVersion)}\"><title>Azure network flow{(meta.Redacted ? " (redacted copy)" : "")}</title><style>{Css}{DarkCanvas}</style></head><body>");

        // Title block (R-SUB-6): scope, snapshot time and who scanned it.
        sb.Append("<header class=\"top\"><div><h1>Azure network flow</h1><div class=\"meta\">");
        sb.Append($"<span>{E(scope)}</span><span>Snapshot <time datetime=\"{meta.TakenAt.UtcDateTime:O}\">{meta.TakenAt.UtcDateTime:dd MMM yyyy HH:mm} UTC</time></span>");
        if (meta.ScannedBy.Length > 0 || meta.AuthMethod.Length > 0)
            sb.Append($"<span>Scanned by {E(meta.ScannedBy.Length > 0 ? meta.ScannedBy : "unknown")}{(meta.AuthMethod.Length > 0 ? $" ({E(meta.AuthMethod)})" : "")}</span>");
        sb.Append($"<span>AzScope {E(meta.ToolVersion)}</span>");
        if (meta.IsSample) sb.Append("<span class=\"badge\">Sample data</span>");
        if (meta.Redacted) sb.Append($"<span class=\"badge\" role=\"note\">{E(SnapshotMeta.RedactedLabel)}</span>");
        sb.Append("</div></div><button type=\"button\" class=\"btn\" id=\"theme\" aria-label=\"Switch between light and dark\">Dark</button></header>");

        int high = s.Findings.Count(f => f.Severity == Severity.High);
        sb.Append("<nav class=\"tabs\" role=\"tablist\" aria-label=\"Report sections\">");
        Tab(sb, "diagram", "Diagram", true);
        Tab(sb, "egress", $"Egress <span class=\"count\">{s.Paths.Count}</span>", false);
        Tab(sb, "findings", $"Findings <span class=\"count{(high > 0 ? " bad" : "")}\">{s.Findings.Count}</span>", false);
        if (s.Inventory.Firewalls.Count > 0) Tab(sb, "firewall", "Firewall rules", false);
        Tab(sb, "scope", "Scope", false);
        sb.Append("</nav><main>");

        // Diagram
        sb.Append("<section id=\"p-diagram\" role=\"tabpanel\" aria-labelledby=\"t-diagram\"><h2 class=\"ph\">Flow diagram</h2>");
        sb.Append("<div class=\"toolbar\"><fieldset class=\"layers\"><legend>Layers</legend>");
        foreach (var l in Enum.GetValues<DiagramLayer>())
            sb.Append($"<label><input type=\"checkbox\" checked data-layer=\"{l}\"><span class=\"sw\" style=\"background:{ExportPalette.For(l)}\"></span>{ExportPalette.LayerName(l)}</label>");
        sb.Append("</fieldset><div class=\"zoom\" role=\"group\" aria-label=\"Zoom\"><button type=\"button\" class=\"btn\" data-zoom=\"out\" aria-label=\"Zoom out\">−</button><button type=\"button\" class=\"btn\" data-zoom=\"in\" aria-label=\"Zoom in\">+</button><button type=\"button\" class=\"btn\" data-zoom=\"fit\">Fit</button><button type=\"button\" class=\"btn\" id=\"reset-layout\" disabled title=\"Put moved items back where the automatic layout places them\">Reset layout</button></div></div>");
        sb.Append("<p class=\"hint\">Click a subnet, VM or other item to highlight it and its connections, or click a line to follow it. Drag an item, or a box by its title, to move it (Shift and the arrow keys move a selected item); drag empty space to pan. Scroll or use + and − to zoom, Esc to clear.</p>");
        sb.Append("<div class=\"dgwrap\"><div class=\"canvas\" id=\"canvas\" tabindex=\"0\" aria-label=\"Network diagram. Arrow keys pan, plus and minus zoom.\">");
        sb.Append(SvgExporter.Render(diagram, interactive: true));
        sb.Append("</div><aside class=\"side\" id=\"side\" aria-live=\"polite\"><p class=\"muted\">Select a subnet to see how it reaches the internet and on-premises, the deciding route and the NSG verdict.</p></aside></div></section>");

        // Egress
        sb.Append("<section id=\"p-egress\" role=\"tabpanel\" aria-labelledby=\"t-egress\" hidden><h2 class=\"ph\">Internet and on-premises paths</h2>");
        Search(sb, "egress-t", "Search subnets, paths and next hops");
        sb.Append("<div class=\"tw\"><table id=\"egress-t\"><thead><tr><th>Subscription</th><th>VNet</th><th>Subnet</th><th>Internet</th><th>Next hop</th><th>Deciding route</th><th>NSG</th><th>On-premises</th><th>Check</th></tr></thead><tbody>");
        foreach (var p in s.Paths)
        {
            var key = DiagramLayout.Key(p.SubnetId);
            var subnet = drawn.Contains(key)
                ? $"<button type=\"button\" class=\"link\" data-trace=\"{E(key)}\">{E(p.SubnetName)}</button>"
                : E(p.SubnetName);
            sb.Append($"<tr><td>{E(index.SubscriptionName(p.SubscriptionId))}</td><td>{E(ResourceIds.NameOf(p.VnetId))}</td><td>{subnet}<div class=\"muted mono\">{E(p.Prefix)}</div></td>");
            sb.Append($"<td><strong>{E(PathLabels.Internet(p.Internet))}</strong><div class=\"muted\">{E(p.InternetPath.Summary)}</div></td><td class=\"mono\">{E(Csv.NextHop(p.InternetPath.DecidingRoute))}</td>");
            sb.Append($"<td class=\"mono\">{E(PathLabels.Route(p.InternetPath.DecidingRoute))}</td><td>{E(p.InternetPath.NsgVerdict)}</td>");
            sb.Append($"<td><strong>{E(PathLabels.OnPremises(p.OnPremises))}</strong><div class=\"muted\">{E(p.OnPremisesPath.Summary)}</div></td><td class=\"{E(p.PolicyCheck)}\">{E(p.PolicyNote)}</td></tr>");
        }
        sb.Append("</tbody></table></div></section>");

        // Findings
        sb.Append("<section id=\"p-findings\" role=\"tabpanel\" aria-labelledby=\"t-findings\" hidden><h2 class=\"ph\">Findings</h2>");
        Search(sb, "findings-t", "Search findings");
        sb.Append("<div class=\"tw\"><table id=\"findings-t\"><thead><tr><th>Severity</th><th>Finding</th><th>Resource</th><th>Detail</th></tr></thead><tbody>");
        foreach (var f in s.Findings.OrderByDescending(f => f.Severity))
        {
            var key = drawnVms.GetValueOrDefault(f.ResourceId) ?? DiagramLayout.Key(f.ResourceId);
            var name = E(ResourceIds.NameOf(f.ResourceId));
            var res = drawn.Contains(key) || drawnVms.ContainsKey(f.ResourceId) ? $"<button type=\"button\" class=\"link\" data-trace=\"{E(key)}\">{name}</button>" : name;
            sb.Append($"<tr><td class=\"sev {f.Severity}\">{f.Severity}</td><td>{E(f.Title)}{(f.Inferred ? " <span class=\"inferred\" title=\"Inferred from configuration. Verify before acting.\">Inferred</span>" : "")}</td><td>{res}</td><td>{E(f.Detail)}</td></tr>");
        }
        if (s.Findings.Count == 0) sb.Append("<tr><td colspan=\"4\" class=\"muted\">No findings.</td></tr>");
        sb.Append("</tbody></table></div></section>");

        // Firewall rules
        if (s.Inventory.Firewalls.Count > 0)
        {
            sb.Append("<section id=\"p-firewall\" role=\"tabpanel\" aria-labelledby=\"t-firewall\" hidden><h2 class=\"ph\">Firewall rules</h2>");
            Search(sb, "fw-t", "Search rules, addresses and ports");
            sb.Append("<div class=\"tw\"><table id=\"fw-t\"><thead><tr><th>Firewall</th><th>#</th><th>Policy</th><th>Collection</th><th>Action</th><th>Rule</th><th>Sources</th><th>Destinations</th><th>Ports</th></tr></thead><tbody>");
            var fr = new FirewallRules(index);
            foreach (var fw in s.Inventory.Firewalls)
                foreach (var r in fr.Flatten(fw))
                    sb.Append($"<tr><td>{E(fw.Name)}</td><td>{r.Order}</td><td>{E(r.PolicyName)}{(r.Inherited ? " <span class=\"muted\">(inherited)</span>" : "")}</td><td>{E(r.GroupName)} › {E(r.CollectionName)}</td><td>{E(r.Action)}</td><td>{E(r.Rule.Name)}</td><td class=\"mono\">{E(string.Join(", ", r.Sources))}</td><td class=\"mono\">{E(string.Join(", ", r.Destinations))}</td><td class=\"mono\">{E(string.Join(", ", r.Rule.DestinationPorts.Concat(r.Rule.Protocols)))}</td></tr>");
            sb.Append("</tbody></table></div></section>");
        }

        // Scope and coverage (R-SUB-6)
        sb.Append("<section id=\"p-scope\" role=\"tabpanel\" aria-labelledby=\"t-scope\" hidden><h2 class=\"ph\">Scope</h2><dl class=\"facts\">");
        sb.Append($"<dt>Scope</dt><dd>{E(scope)}{(meta.Scope.IsSingleSubscription ? ". Other subscriptions were not listed, and resources they own appear as Outside scope." : "")}</dd>");
        sb.Append($"<dt>Referenced resources</dt><dd>{(meta.Scope.FollowedReferences ? "Read by ID where you had access" : "Not read; shown as placeholders")}</dd>");
        sb.Append($"<dt>Effective routes</dt><dd>{(meta.EffectiveStateRequested ? "Requested" : "Not requested; routes are computed")}</dd>");
        sb.Append($"<dt>Tenants</dt><dd>{meta.TenantIds.Count}</dd></dl>");
        if (meta.Warnings.Count > 0)
        {
            sb.Append("<h3>Warnings</h3><ul class=\"warn\">");
            foreach (var w in meta.Warnings) sb.Append($"<li>{E(w)}</li>");
            sb.Append("</ul>");
        }
        sb.Append("<h3>Subscriptions</h3><div class=\"tw\"><table><thead><tr><th>Name</th><th>Subscription ID</th><th>Tenant</th><th>Coverage</th></tr></thead><tbody>");
        foreach (var sub in s.Inventory.Subscriptions.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
            sb.Append($"<tr><td>{E(sub.Name)}</td><td class=\"mono\">{E(sub.Id)}</td><td class=\"mono\">{E(sub.TenantId)}</td><td>{E(PathLabels.Coverage(sub.Coverage))}</td></tr>");
        sb.Append("</tbody></table></div>");
        if (s.Inventory.ExternalReferences.Count > 0)
        {
            sb.Append("<h3>Outside the scope</h3><div class=\"tw\"><table><thead><tr><th>Resource</th><th>Type</th><th>Referenced by</th><th>Reason</th><th>Read</th></tr></thead><tbody>");
            foreach (var x in s.Inventory.ExternalReferences)
                sb.Append($"<tr><td title=\"{E(x.Id)}\">{E(x.Name)}</td><td>{E(x.Kind)}</td><td>{E(ResourceIds.NameOf(x.ReferencedBy))}</td><td>{E(x.Reason)}</td><td>{(x.Followed ? "Yes" : "No")}</td></tr>");
            sb.Append("</tbody></table></div>");
        }
        sb.Append("</section></main>");

        sb.Append("<script type=\"application/json\" id=\"aa-data\">").Append(TraceData(s, drawn)).Append("</script>");
        sb.Append("<script>").Append(Js).Append("</script></body></html>");
        return sb.ToString();
    }

    private static void Tab(StringBuilder sb, string id, string label, bool selected) =>
        sb.Append($"<button type=\"button\" role=\"tab\" id=\"t-{id}\" aria-controls=\"p-{id}\" aria-selected=\"{(selected ? "true" : "false")}\" tabindex=\"{(selected ? 0 : -1)}\">{label}</button>");

    private static void Search(StringBuilder sb, string table, string label) =>
        sb.Append($"<input type=\"search\" class=\"search\" data-filter=\"{table}\" placeholder=\"{E(label)}\" aria-label=\"{E(label)}\">");

    /// <summary>Per-subnet trace data for the side panel. The default JSON encoder escapes &lt; and &gt;, so it is safe inside a script element.</summary>
    private static string TraceData(Snapshot s, HashSet<string> drawn)
    {
        var index = new NetworkIndex(s.Inventory);
        object Path(ResolvedPath p, string cls) => new
        {
            cls,
            summary = p.Summary,
            hop = Csv.NextHop(p.DecidingRoute),
            route = PathLabels.Route(p.DecidingRoute),
            nsg = p.NsgVerdict ?? "",
            outside = p.PartlyOutsideScope,
            hops = p.Hops.Select(h => new { label = h.Label, detail = h.Detail, ext = h.External }),
        };
        var subnets = new Dictionary<string, object>();
        foreach (var p in s.Paths)
        {
            var key = DiagramLayout.Key(p.SubnetId);
            if (!drawn.Contains(key) || subnets.ContainsKey(key)) continue;
            subnets[key] = new
            {
                name = p.SubnetName,
                prefix = p.Prefix,
                vnet = ResourceIds.NameOf(p.VnetId),
                sub = index.SubscriptionName(p.SubscriptionId),
                verified = p.Verified,
                check = p.PolicyCheck,
                note = p.PolicyNote,
                internet = Path(p.InternetPath, PathLabels.Internet(p.Internet)),
                onprem = Path(p.OnPremisesPath, PathLabels.OnPremises(p.OnPremises)),
                eastwest = p.EastWest.Select(e => new { remote = e.RemoteVnetName, summary = e.Summary, outside = e.PartlyOutsideScope }),
                paas = p.PaasPaths.Select(x => new { summary = x.Summary, bypass = x.BypassesInspection }),
            };
        }
        return JsonSerializer.Serialize(new { subnets });
    }

    /// <summary>
    /// Re-themes the exported SVG for dark mode on screen. The SVG keeps the light export palette as
    /// presentation attributes (so Visio, draw.io and print stay light); CSS overrides them by value.
    /// </summary>
    private static readonly string DarkCanvas = BuildDarkCanvas();

    private static string BuildDarkCanvas()
    {
        const string bg = "#141417", panel = "#1f1f23", muted = "#27272a", warnSoft = "#3a2a06";
        var c = ".canvas";
        var rules = new StringBuilder();
        void R(string selector, string decl) => rules.Append($"{selector}{{{decl}}}");
        R($"{c}", $"--canvas:{bg}");
        R($"{c} rect[fill=\"#FAFAFA\"]", $"fill:{bg}");
        R($"{c} rect[fill=\"{ExportPalette.Panel}\"]", $"fill:{panel}");
        R($"{c} rect[fill=\"{ExportPalette.Muted}\"]", $"fill:{muted}");
        R($"{c} rect[fill=\"{ExportPalette.WarnSoft}\"]", $"fill:{warnSoft}");
        R($"{c} rect[stroke=\"{ExportPalette.Border}\"]", "stroke:#3f3f46");
        R($"{c} rect[stroke=\"{ExportPalette.Text2}\"]", "stroke:#71717a");
        R($"{c} rect[stroke=\"{ExportPalette.Text}\"]", "stroke:#a1a1aa");
        R($"{c} rect[stroke=\"{ExportPalette.Warn}\"]", "stroke:#ca8a04");
        R($"{c} text[fill=\"{ExportPalette.Text}\"]", "fill:#fafafa");
        R($"{c} text[fill=\"{ExportPalette.Text2}\"]", "fill:#a1a1aa");
        R($"{c} text[fill=\"{ExportPalette.Warn}\"]", "fill:#facc15");
        R($"{c} text[stroke=\"#FAFAFA\"]", $"stroke:{bg}");
        R($"{c} .sh:hover>rect,{c} .sh:focus-visible>rect,{c} .sn.cur>rect,{c} .sh.fx>rect", "stroke:#93c5fd");
        foreach (var (light, dark) in new[] { (ExportPalette.Internet, "#fb923c"), (ExportPalette.OnPrem, "#60a5fa"), (ExportPalette.EastWest, "#2dd4bf"), (ExportPalette.Peering, "#a1a1aa"), (ExportPalette.Inbound, "#a78bfa") })
        {
            R($"{c} [stroke=\"{light}\"]", $"stroke:{dark}");
            R($"{c} path[fill=\"{light}\"],{c} text[fill=\"{light}\"]", $"fill:{dark}");
        }
        var r = rules.ToString();
        var scoped = r.Replace(c + " ", ":root[data-theme=dark] " + c + " ").Replace(c + "{", ":root[data-theme=dark] " + c + "{");
        var system = r.Replace(c + " ", ":root:not([data-theme=light]) " + c + " ").Replace(c + "{", ":root:not([data-theme=light]) " + c + "{");
        return $"@media screen and (prefers-color-scheme:dark){{{system}}}@media screen{{{scoped}}}";
    }

    private const string Css = """
:root{--bg:#f4f4f5;--panel:#fff;--text:#18181b;--text2:#52525b;--border:#d4d4d8;--accent:#1d4ed8;--accent-soft:#dbeafe;--bad:#b91c1c;--warn:#a16207;--ok:#15803d;--canvas:#fafafa;--font:"Segoe UI",system-ui,-apple-system,sans-serif;--mono:"Cascadia Mono",Consolas,ui-monospace,monospace;color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#09090b;--panel:#18181b;--text:#fafafa;--text2:#a1a1aa;--border:#3f3f46;--accent:#93c5fd;--accent-soft:#1e3a8a;--bad:#f87171;--warn:#facc15;--ok:#4ade80;color-scheme:dark}}
:root[data-theme=dark]{--bg:#09090b;--panel:#18181b;--text:#fafafa;--text2:#a1a1aa;--border:#3f3f46;--accent:#93c5fd;--accent-soft:#1e3a8a;--bad:#f87171;--warn:#facc15;--ok:#4ade80;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 var(--font)}
.top{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;padding:20px 24px 12px}h1{font-size:20px;margin:0 0 6px;font-weight:600}
.meta{display:flex;flex-wrap:wrap;gap:4px 16px;color:var(--text2);font-size:13px}.badge{background:var(--accent-soft);color:var(--text);padding:0 8px;border-radius:4px}
.tabs{display:flex;gap:2px;padding:0 24px;border-bottom:1px solid var(--border);overflow-x:auto}
.tabs [role=tab]{font:inherit;color:var(--text2);background:none;border:0;border-bottom:2px solid transparent;padding:10px 14px;cursor:pointer;white-space:nowrap}
.tabs [role=tab][aria-selected=true]{color:var(--text);border-bottom-color:var(--accent);font-weight:600}
.count{display:inline-block;min-width:20px;padding:0 6px;margin-left:4px;border-radius:10px;background:var(--border);color:var(--text);font-size:12px;text-align:center}.count.bad{background:var(--bad);color:#fff}
main{padding:16px 24px 32px}.ph{position:absolute;left:-9999px}h3{font-size:15px;margin:24px 0 8px}
.btn{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:5px 12px;cursor:pointer;min-height:32px}.btn:hover{border-color:var(--text2)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.toolbar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px 16px}
.layers{display:flex;flex-wrap:wrap;gap:4px 16px;border:0;margin:0;padding:0}.layers legend{float:left;margin-right:12px;color:var(--text2)}
.layers label{display:inline-flex;align-items:center;gap:6px;cursor:pointer;min-height:32px}.sw{display:inline-block;width:18px;height:4px;border-radius:2px}
.zoom{display:flex;gap:4px}.zoom .btn{min-width:36px}.hint{color:var(--text2);font-size:13px;margin:6px 0 10px}
.dgwrap{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:12px}
.canvas{height:72vh;min-height:360px;background:var(--canvas);border:1px solid var(--border);border-radius:6px;overflow:hidden;cursor:grab;touch-action:none}
.canvas.drag,.canvas.drag *{cursor:grabbing!important}.btn:disabled{opacity:.5;cursor:default}.hdl{cursor:move}.sh{cursor:pointer}.canvas svg{display:block;width:100%;height:100%;user-select:none}
.side{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:14px 16px;max-height:72vh;overflow:auto}
.side h4{margin:0;font-size:16px}.side h5{margin:16px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--text2)}
.side dl{display:grid;grid-template-columns:96px 1fr;gap:2px 8px;margin:4px 0}.side dt{color:var(--text2)}.side dd{margin:0;word-break:break-word}
.side ol{margin:6px 0 0;padding-left:20px}.side li.warn{color:var(--warn)}.side li{margin:2px 0}.side .cls{font-weight:600}.side .x{float:right}
.sh,.cn{cursor:pointer}.sh:hover>rect{stroke:#1d4ed8}.sh:focus{outline:none}.sh:focus-visible>rect,.sn.cur>rect,.sh.fx>rect{stroke:#1d4ed8;stroke-width:2.5}.hit{pointer-events:stroke}
.off-Internet .cn[data-layer=Internet],.off-OnPremises .cn[data-layer=OnPremises],.off-EastWest .cn[data-layer=EastWest],.off-Peering .cn[data-layer=Peering],.off-Inbound .cn[data-layer=Inbound]{display:none}
.foc .cn{opacity:.18}.foc .cn.hl{opacity:1}.foc .cn.hl path:not(.hit){stroke-width:3.5}.foc.line .cn.hl path:not(.hit){stroke-width:4.5}.foc .cn.hl text{font-weight:600}.foc .sh{opacity:.35}.foc .sh.lit{opacity:1}
.search{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:6px 10px;width:min(420px,100%);margin-bottom:10px}
.tw{overflow-x:auto;border:1px solid var(--border);border-radius:6px;background:var(--panel)}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top;font-size:13px}th{color:var(--text2);font-weight:500;background:var(--panel);position:sticky;top:0}tr:last-child td{border-bottom:0}
.muted{color:var(--text2)}.mono{font-family:var(--mono);font-size:12px}
.link{font:inherit;color:var(--accent);background:none;border:0;padding:0;cursor:pointer;text-decoration:underline;text-align:left}
.sev.High,.Bypass{color:var(--bad);font-weight:600}.sev.Medium{color:var(--warn);font-weight:600}.Ok{color:var(--ok)}
.inferred{font-size:11px;padding:1px 6px;border:1px solid var(--warn);border-radius:3px;color:var(--warn);margin-left:6px}
.facts{display:grid;grid-template-columns:180px 1fr;gap:6px 12px;margin:0}.facts dt{color:var(--text2)}.facts dd{margin:0}.warn li{color:var(--warn)}
@media (max-width:900px){.dgwrap{grid-template-columns:1fr}.canvas{height:60vh}.side{max-height:none}.top,main{padding-left:16px;padding-right:16px}.tabs{padding:0 16px}.facts{grid-template-columns:1fr}}
@media print{
:root{--bg:#fff;--panel:#fff;--text:#000;--text2:#444;--border:#bbb;color-scheme:light}
#theme,.tabs,.toolbar,.hint,.search,.zoom{display:none!important}
[role=tabpanel][hidden]{display:block!important}[role=tabpanel]{break-before:page}#p-diagram{break-before:auto}
.ph{position:static;font-size:16px;margin:0 0 8px}main{padding:0 12px}.top{padding:12px}
.dgwrap{display:block}.canvas{height:auto;border:0;overflow:visible}.canvas svg{height:auto}.side:empty,.side .muted:only-child{display:none}.side{max-height:none;margin-top:12px}
th{position:static}tr{break-inside:avoid}.link{color:#000;text-decoration:none}}
""";

    private const string Js = """
(function () {
  'use strict';
  var D = JSON.parse(document.getElementById('aa-data').textContent);
  var root = document.documentElement;

  // Theme: follows the system unless the toggle was used.
  var dark = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  var themeBtn = document.getElementById('theme');
  function effective() { var t = root.getAttribute('data-theme'); return t || (dark && dark.matches ? 'dark' : 'light'); }
  function paintTheme() { themeBtn.textContent = effective() === 'dark' ? 'Light' : 'Dark'; }
  try { var saved = localStorage.getItem('aa-theme'); if (saved === 'light' || saved === 'dark') root.setAttribute('data-theme', saved); } catch (e) {}
  themeBtn.addEventListener('click', function () {
    var next = effective() === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    try { localStorage.setItem('aa-theme', next); } catch (e) {}
    paintTheme();
  });
  if (dark && dark.addEventListener) dark.addEventListener('change', paintTheme);
  paintTheme();

  // Tabs
  var tabs = Array.prototype.slice.call(document.querySelectorAll('[role=tab]'));
  function show(tab) {
    tabs.forEach(function (t) {
      var on = t === tab;
      t.setAttribute('aria-selected', on ? 'true' : 'false');
      t.tabIndex = on ? 0 : -1;
      document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
    });
  }
  tabs.forEach(function (t, i) {
    t.addEventListener('click', function () { show(t); });
    t.addEventListener('keydown', function (e) {
      var j = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : -1;
      if (j < 0 && e.key !== 'ArrowLeft') return;
      j = (j + tabs.length) % tabs.length;
      e.preventDefault(); show(tabs[j]); tabs[j].focus();
    });
  });

  // Table search
  Array.prototype.forEach.call(document.querySelectorAll('input[data-filter]'), function (input) {
    var rows = document.getElementById(input.getAttribute('data-filter')).tBodies[0].rows;
    input.addEventListener('input', function () {
      var q = input.value.trim().toLowerCase();
      for (var i = 0; i < rows.length; i++) rows[i].hidden = q.length > 0 && rows[i].textContent.toLowerCase().indexOf(q) < 0;
    });
  });

  // Diagram
  var canvas = document.getElementById('canvas');
  var svg = canvas.querySelector('svg');
  var side = document.getElementById('side');
  var placeholder = side.innerHTML;
  var base = svg.getAttribute('viewBox').split(/\s+/).map(Number);
  var vb = base.slice();
  svg.removeAttribute('width'); svg.removeAttribute('height');
  function apply() { svg.setAttribute('viewBox', vb.join(' ')); }
  function scale() { var r = canvas.getBoundingClientRect(); return Math.max(vb[2] / r.width, vb[3] / r.height); }
  function zoomAt(f, cx, cy) {
    var w = vb[2] * f;
    if (w < base[2] / 12 || w > base[2] * 3) return;
    var r = canvas.getBoundingClientRect();
    if (cx === undefined) { cx = r.left + r.width / 2; cy = r.top + r.height / 2; }
    var pt = svg.createSVGPoint(); pt.x = cx; pt.y = cy;
    var p = pt.matrixTransform(svg.getScreenCTM().inverse());
    vb = [p.x - (p.x - vb[0]) * f, p.y - (p.y - vb[1]) * f, vb[2] * f, vb[3] * f];
    apply();
  }
  // Moving items. Every shape carries where the layout put it (data-b) and the box it sits in (data-p). A drag moves a shape
  // and everything inside it, grows the boxes around it so the nesting still reads (as the app does), and redraws its lines:
  // simple elbows while the mouse moves, then on release a grid route round the boxes (the app's router, simplified). Moves
  // are remembered in this browser for this snapshot; Reset layout puts everything back. Only this page changes, never Azure.
  var Layout = (function () {
    var nodes = {}, list = [], kids = {}, conns = [], S = null, start = [], timer = 0;
    var resetBtn = document.getElementById('reset-layout');
    var key = 'aa-layout:' + (svg.querySelector('text') ? svg.querySelector('text').textContent : '') + '|' + (svg.querySelectorAll('text')[1] || { textContent: '' }).textContent + '|' + canvas.querySelectorAll('[data-b]').length + '|' + canvas.querySelectorAll('.cn').length;
    function nums(v) { return v.split(' ').map(Number); }
    canvas.querySelectorAll('[data-b]').forEach(function (g) {
      var b = nums(g.getAttribute('data-b'));
      var n = { id: g.getAttribute('data-id'), p: g.getAttribute('data-p') || '', kind: g.getAttribute('data-kind') || '', g: g,
        rect: g.querySelector('rect'), hc: g.querySelector('.hc'), hdl: g.querySelector(':scope>.hdl'),
        b: { x: b[0], y: b[1], w: b[2], h: b[3] }, ox: 0, oy: 0 };
      n.box = { x: n.b.x, y: n.b.y, w: n.b.w, h: n.b.h };
      n.hdlH = n.hdl ? +n.hdl.getAttribute('height') : 0;
      nodes[n.id] = n; list.push(n);
    });
    list.forEach(function (n) { if (n.p && nodes[n.p]) (kids[n.p] = kids[n.p] || []).push(n); });
    function depth(n) { var d = 0; for (var c = n; c.p && nodes[c.p]; c = nodes[c.p]) d++; return d; }
    list.forEach(function (n) { n.depth = depth(n); });
    var deepFirst = list.slice().sort(function (a, b) { return b.depth - a.depth; });
    canvas.querySelectorAll('.cn').forEach(function (g) {
      var paths = g.querySelectorAll('path'), t = g.querySelector('text');
      var pts = (g.getAttribute('data-pts') || '').split(' ').filter(Boolean).map(function (q) { return q.split(',').map(Number); });
      conns.push({ g: g, a: nodes[g.getAttribute('data-from')], b: nodes[g.getAttribute('data-to')], paths: paths, label: t,
        d0: paths[paths.length - 1].getAttribute('d'), pts0: pts, pts: pts, tx0: t ? +t.getAttribute('x') : 0, ty0: t ? +t.getAttribute('y') : 0, moved: false });
    });
    function nodeFor(g) { var c = g.classList.contains('hdl') ? g.parentNode : g; return nodes[c.getAttribute('data-id')] || null; }
    function subtree(n) { var out = [], st = [n]; while (st.length) { var x = st.pop(); out.push(x); (kids[x.id] || []).forEach(function (k) { st.push(k); }); } return out; }

    // Boxes: each shape at its offset, then every box grown (innermost first) round what is inside it.
    function relayout() {
      list.forEach(function (n) { n.box = { x: n.b.x + n.ox, y: n.b.y + n.oy, w: n.b.w, h: n.b.h }; });
      deepFirst.forEach(function (n) {
        var ks = kids[n.id]; if (!ks || n.kind === 'Folded') return;
        var pad = 8, top = n.kind === 'Subnet' ? 30 : 40, x0 = n.box.x, y0 = n.box.y, x1 = n.box.x + n.box.w, y1 = n.box.y + n.box.h;
        ks.forEach(function (k) {
          // Only what moved within this box can stretch it: the layout's own spacing stays as drawn.
          if (k.box.w === k.b.w && k.box.h === k.b.h && k.box.x - n.ox === k.b.x && k.box.y - n.oy === k.b.y) return;
          x0 = Math.min(x0, k.box.x - pad); y0 = Math.min(y0, k.box.y - top); x1 = Math.max(x1, k.box.x + k.box.w + pad); y1 = Math.max(y1, k.box.y + k.box.h + pad);
        });
        n.box = { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
      });
      list.forEach(paint);
    }
    function paint(n) {
      if (n.ox || n.oy) n.g.setAttribute('transform', 'translate(' + n.ox + ' ' + n.oy + ')'); else n.g.removeAttribute('transform');
      var lx = n.box.x - n.ox, ly = n.box.y - n.oy;
      if (n.rect) { n.rect.setAttribute('x', lx); n.rect.setAttribute('y', ly); n.rect.setAttribute('width', n.box.w); n.rect.setAttribute('height', n.box.h); }
      if (n.hdl) { n.hdl.setAttribute('x', lx); n.hdl.setAttribute('y', ly); n.hdl.setAttribute('width', n.box.w); n.hdl.setAttribute('height', n.kind === 'Folded' ? n.box.h : n.hdlH); }
      if (n.hc) { var hx = lx - n.b.x, hy = ly - n.b.y; if (hx || hy) n.hc.setAttribute('transform', 'translate(' + hx + ' ' + hy + ')'); else n.hc.removeAttribute('transform'); }
    }
    function same(n) { return n.box.x === n.b.x && n.box.y === n.b.y && n.box.w === n.b.w && n.box.h === n.b.h; }
    function shift(n) { return n.box.w === n.b.w && n.box.h === n.b.h ? [n.box.x - n.b.x, n.box.y - n.b.y] : null; }

    // Lines
    function pathData(p) {
      if (p.length < 2) return '';
      var d = 'M' + p[0][0] + ',' + p[0][1];
      for (var i = 1; i < p.length; i++) {
        var c = p[i];
        if (i === p.length - 1) { d += ' L' + c[0] + ',' + c[1]; break; }
        var a = p[i - 1], b = p[i + 1];
        var r = Math.min(8, Math.max(Math.abs(c[0] - a[0]), Math.abs(c[1] - a[1])) / 2, Math.max(Math.abs(b[0] - c[0]), Math.abs(b[1] - c[1])) / 2);
        d += ' L' + (c[0] + Math.sign(a[0] - c[0]) * r) + ',' + (c[1] + Math.sign(a[1] - c[1]) * r) + ' Q' + c[0] + ',' + c[1] + ' ' + (c[0] + Math.sign(b[0] - c[0]) * r) + ',' + (c[1] + Math.sign(b[1] - c[1]) * r);
      }
      return d;
    }
    function setLine(c, pts) {
      c.pts = pts;
      var d = pathData(pts);
      c.paths.forEach(function (p) { p.setAttribute('d', d); });
      if (c.label) {
        // On the longest run, as near its middle as it fits.
        var best = 0, at = [c.tx0, c.ty0];
        for (var i = 1; i < pts.length; i++) { var l = Math.abs(pts[i][0] - pts[i - 1][0]) + Math.abs(pts[i][1] - pts[i - 1][1]); if (l > best) { best = l; at = [(pts[i][0] + pts[i - 1][0]) / 2, (pts[i][1] + pts[i - 1][1]) / 2 + 4]; } }
        c.label.setAttribute('x', at[0]); c.label.setAttribute('y', at[1]);
      }
    }
    function restore(c) {
      c.pts = c.pts0; c.moved = false;
      c.paths.forEach(function (p) { p.setAttribute('d', c.d0); });
      if (c.label) { c.label.setAttribute('x', c.tx0); c.label.setAttribute('y', c.ty0); }
    }
    function elbow(a, b) {
      var A = a.box, B = b.box, right = B.x + B.w / 2 >= A.x + A.w / 2;
      var x1 = right ? A.x + A.w : A.x, x2 = right ? B.x : B.x + B.w, mx = (x1 + x2) / 2, ay = A.y + A.h / 2, by = B.y + B.h / 2;
      return [[x1, ay], [mx, ay], [mx, by], [x2, by]];
    }
    // A line whose ends both kept their place is left alone; one whose ends moved together moves with them.
    function follow(c, final) {
      if (!c.a || !c.b || !c.pts0.length) return false;
      if (same(c.a) && same(c.b)) { if (c.moved) restore(c); return false; }
      var sa = shift(c.a), sb = shift(c.b);
      if (sa && sb && sa[0] === sb[0] && sa[1] === sb[1]) {
        setLine(c, c.pts0.map(function (q) { return [q[0] + sa[0], q[1] + sa[1]]; })); c.moved = true;
        if (c.label) { c.label.setAttribute('x', c.tx0 + sa[0]); c.label.setAttribute('y', c.ty0 + sa[1]); }
        return false;
      }
      c.moved = true;
      if (!final) { setLine(c, elbow(c.a, c.b)); return false; }
      return true;
    }

    // Grid route (A*) between the facing sides of two boxes, round every solid box but the line's own ends and what holds them.
    function solid(n) { return !(n.kind === 'Subscription' || n.kind === 'Vnet' || n.kind === 'ExternalColumn'); }
    function route(lines) {
      if (!lines.length) return;
      var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
      list.forEach(function (n) { minX = Math.min(minX, n.box.x); minY = Math.min(minY, n.box.y); maxX = Math.max(maxX, n.box.x + n.box.w); maxY = Math.max(maxY, n.box.y + n.box.h); });
      minX -= 40; minY -= 40; maxX += 40; maxY += 40;
      var step = 8; while ((maxX - minX) / step * ((maxY - minY) / step) > 300000) step += 4;
      var nx = Math.ceil((maxX - minX) / step) + 1, ny = Math.ceil((maxY - minY) / step) + 1, N = nx * ny;
      var owner = new Int32Array(N).fill(-1), hdr = new Uint8Array(N), used = new Uint8Array(N);
      function paintCells(x0, y0, x1, y1, f) {
        var i0 = Math.max(0, Math.ceil((x0 - minX) / step)), i1 = Math.min(nx - 1, Math.floor((x1 - minX) / step));
        var j0 = Math.max(0, Math.ceil((y0 - minY) / step)), j1 = Math.min(ny - 1, Math.floor((y1 - minY) / step));
        for (var j = j0; j <= j1; j++) for (var i = i0; i <= i1; i++) f(j * nx + i);
      }
      function area(k) { return list[k].box.w * list[k].box.h; }
      list.forEach(function (n, k) {
        var b = n.box;
        if (solid(n)) paintCells(b.x - 2, b.y - 2, b.x + b.w + 2, b.y + b.h + 2, function (c) { if (owner[c] < 0 || area(owner[c]) > area(k)) owner[c] = k; });
        else paintCells(b.x, b.y, b.x + b.w, b.y + (n.kind === 'Vnet' ? 40 : 34), function (c) { hdr[c] = 1; });
      });
      // Lines that were not moved keep their lanes: running along one costs a little more.
      conns.forEach(function (c) {
        if (lines.indexOf(c) >= 0) return;
        for (var i = 1; i < c.pts.length; i++) paintCells(Math.min(c.pts[i][0], c.pts[i - 1][0]), Math.min(c.pts[i][1], c.pts[i - 1][1]), Math.max(c.pts[i][0], c.pts[i - 1][0]), Math.max(c.pts[i][1], c.pts[i - 1][1]), function (x) { used[x] = Math.min(used[x] + 1, 4); });
      });
      var index = {}; list.forEach(function (n, k) { index[n.id] = k; });
      var DX = [1, 0, -1, 0], DY = [0, 1, 0, -1], g = new Int32Array(N * 4), from = new Int32Array(N * 4), stamp = new Int32Array(N * 4), gen = 0;
      lines.forEach(function (c) {
        var mine = {}; [c.a, c.b].forEach(function (n) { for (var x = n; x; x = x.p ? nodes[x.p] : null) mine[index[x.id]] = 1; });
        var ia = index[c.a.id], ib = index[c.b.id];
        function free(cell) { var o = owner[cell]; return o < 0 || (mine[o] && o !== ia && o !== ib); }
        function ports(n, out) {
          var r = [], b = n.box, jc = Math.round((b.y + b.h / 2 - minY) / step);
          var j0 = Math.ceil((b.y + 6 - minY) / step), j1 = Math.floor((b.y + b.h - 6 - minY) / step);
          var il = Math.floor((b.x - 2.01 - minX) / step), ir = Math.ceil((b.x + b.w + 2.01 - minX) / step), leftOk = n.kind !== 'Internet' && n.kind !== 'OnPremises';
          for (var j = Math.max(0, j0); j <= Math.min(ny - 1, j1); j++) {
            var cost = 2 * Math.abs(j - jc), y = minY + j * step;
            if (leftOk && il >= 0 && free(j * nx + il)) r.push({ cell: j * nx + il, dir: out ? 2 : 0, cost: cost, pt: [b.x, y] });
            if (ir < nx && free(j * nx + ir)) r.push({ cell: j * nx + ir, dir: out ? 0 : 2, cost: cost, pt: [b.x + b.w, y] });
          }
          return r;
        }
        var starts = ports(c.a, true), goals = ports(c.b, false), goalAt = {};
        goals.forEach(function (q) { if (!goalAt[q.cell] || goalAt[q.cell].cost > q.cost) goalAt[q.cell] = q; });
        if (!starts.length || !goals.length) { setLine(c, elbow(c.a, c.b)); return; }
        function h(cell) { var ci = cell % nx, cj = (cell - ci) / nx, best = Infinity; goals.forEach(function (q) { var d = Math.abs(q.cell % nx - ci) + Math.abs(Math.floor(q.cell / nx) - cj); if (d < best) best = d; }); return best; }
        // A small binary heap on (f, sequence).
        var heap = [], seq = 0;
        function push(st, f) { heap.push([f, seq++, st]); var i = heap.length - 1; while (i > 0) { var p = (i - 1) >> 1; if (heap[p][0] < heap[i][0] || (heap[p][0] === heap[i][0] && heap[p][1] < heap[i][1])) break; var t = heap[p]; heap[p] = heap[i]; heap[i] = t; i = p; } }
        function pop() { var top = heap[0], last = heap.pop(); if (heap.length) { heap[0] = last; var i = 0; for (;;) { var l = 2 * i + 1, r = l + 1, m = i; if (l < heap.length && (heap[l][0] < heap[m][0] || (heap[l][0] === heap[m][0] && heap[l][1] < heap[m][1]))) m = l; if (r < heap.length && (heap[r][0] < heap[m][0] || (heap[r][0] === heap[m][0] && heap[r][1] < heap[m][1]))) m = r; if (m === i) break; var t = heap[m]; heap[m] = heap[i]; heap[i] = t; i = m; } } return top; }
        gen++;
        function G(st) { return stamp[st] === gen ? g[st] : Infinity; }
        starts.forEach(function (q) { var st = q.cell * 4 + q.dir; if (q.cost >= G(st)) return; g[st] = q.cost; stamp[st] = gen; from[st] = -1; push(st, q.cost + 2 * h(q.cell)); });
        var bestEnd = -1, bestCost = Infinity, expanded = 0;
        while (heap.length) {
          var top = pop(), st = top[2];
          if (top[0] >= bestCost || ++expanded > 200000) break;
          var cell = st >> 2, dir = st & 3, cost = g[st];
          if (top[0] > cost + 2 * h(cell)) continue;
          var gq = goalAt[cell];
          if (gq) { var total = cost + gq.cost + (dir === gq.dir ? 0 : 12); if (total < bestCost) { bestCost = total; bestEnd = st; } }
          var ci = cell % nx, cj = (cell - ci) / nx;
          for (var nd = 0; nd < 4; nd++) {
            if (nd === ((dir + 2) & 3)) continue;
            var ni = ci + DX[nd], nj = cj + DY[nd];
            if (ni < 0 || nj < 0 || ni >= nx || nj >= ny) continue;
            var nc = nj * nx + ni;
            if (!free(nc)) continue;
            var s1 = 1 + (nd === dir ? 0 : 6) + (hdr[nc] ? 10 : 0) + used[nc] * 3, ns = nc * 4 + nd, ng = cost + s1;
            if (ng < G(ns)) { g[ns] = ng; stamp[ns] = gen; from[ns] = st; push(ns, ng + 2 * h(nc)); }
          }
        }
        if (bestEnd < 0) { setLine(c, elbow(c.a, c.b)); return; }
        var cells = []; for (var x = bestEnd; x >= 0; x = from[x]) cells.push(x >> 2);
        cells.reverse();
        var sp = starts.filter(function (q) { return q.cell === cells[0]; })[0].pt, ep = goalAt[cells[cells.length - 1]].pt;
        var pts = [sp].concat(cells.map(function (k) { return [minX + (k % nx) * step, minY + Math.floor(k / nx) * step]; }), [ep]);
        var clean = [];
        pts.forEach(function (p) { var l = clean[clean.length - 1]; if (!l || Math.abs(l[0] - p[0]) > 0.5 || Math.abs(l[1] - p[1]) > 0.5) clean.push(p); });
        for (var i = clean.length - 2; i >= 1; i--)
          if ((Math.abs(clean[i - 1][0] - clean[i][0]) < 0.5 && Math.abs(clean[i][0] - clean[i + 1][0]) < 0.5) || (Math.abs(clean[i - 1][1] - clean[i][1]) < 0.5 && Math.abs(clean[i][1] - clean[i + 1][1]) < 0.5)) clean.splice(i, 1);
        setLine(c, clean);
        cells.forEach(function (k) { used[k] = Math.min(used[k] + 1, 4); });
      });
    }
    // A line left where it was but now running through a moved box is routed again too.
    function blocked(c, boxes) {
      for (var i = 1; i < c.pts.length; i++) {
        var x0 = Math.min(c.pts[i][0], c.pts[i - 1][0]), x1 = Math.max(c.pts[i][0], c.pts[i - 1][0]), y0 = Math.min(c.pts[i][1], c.pts[i - 1][1]), y1 = Math.max(c.pts[i][1], c.pts[i - 1][1]);
        for (var k = 0; k < boxes.length; k++) {
          var n = boxes[k], b = n.box;
          if (n === c.a || n === c.b || !solid(n) || contains(n, c.a) || contains(n, c.b)) continue;
          if (x1 > b.x && x0 < b.x + b.w && y1 > b.y && y0 < b.y + b.h) return true;
        }
      }
      return false;
    }
    function contains(outer, n) { for (var x = n; x; x = x.p ? nodes[x.p] : null) if (x === outer) return true; return false; }
    function settle(movedNodes) {
      relayout();
      var todo = conns.filter(function (c) { return follow(c, true); });
      var boxes = movedNodes || list.filter(function (n) { return !same(n); });
      conns.forEach(function (c) { if (todo.indexOf(c) < 0 && c.a && c.b && blocked(c, boxes)) { c.moved = true; todo.push(c); } });
      route(todo);
      conns.forEach(function (c) { if (c.label) c.label.style.display = ''; });
      fitBase();
      resetBtn.disabled = !list.some(function (n) { return n.ox || n.oy; });
    }
    function fitBase() {
      var x0 = 0, y0 = base0[1], x1 = base0[0] + base0[2], y1 = base0[1] + base0[3];
      list.forEach(function (n) { x0 = Math.min(x0, n.box.x - 20); y0 = Math.min(y0, n.box.y - 20); x1 = Math.max(x1, n.box.x + n.box.w + 20); y1 = Math.max(y1, n.box.y + n.box.h + 20); });
      base = [x0, y0, x1 - x0, y1 - y0];
    }
    function save() {
      var o = {}; list.forEach(function (n) { if (n.ox || n.oy) o[n.id] = [Math.round(n.ox), Math.round(n.oy)]; });
      try { if (Object.keys(o).length) localStorage.setItem(key, JSON.stringify(o)); else localStorage.removeItem(key); } catch (e) {}
    }
    var base0 = base.slice();
    function begin(n) {
      S = subtree(n); start = S.map(function (x) { return [x.ox, x.oy]; });
      // Raise what is being moved above the other boxes (lines stay on top), so it never hides behind a neighbour.
      var firstLine = svg.querySelector('.cn');
      S.map(function (x) { return x.g; }).sort(function (p, q) { return p.compareDocumentPosition(q) & 4 ? -1 : 1; })
        .forEach(function (g) { g.parentNode.insertBefore(g, firstLine); });
      var ids = {}; S.forEach(function (x) { ids[x.id] = 1; });
      conns.forEach(function (c) { if (c.label && ((c.a && ids[c.a.id]) || (c.b && ids[c.b.id]))) c.label.style.display = 'none'; });
    }
    function moveTo(dx, dy) {
      if (!S) return;
      S.forEach(function (x, i) { x.ox = Math.round(start[i][0] + dx); x.oy = Math.round(start[i][1] + dy); });
      if (timer) return;
      timer = requestAnimationFrame(function () { timer = 0; relayout(); conns.forEach(function (c) { follow(c, false); }); });
    }
    function end() {
      if (!S) return;
      if (timer) { cancelAnimationFrame(timer); timer = 0; }
      settle(S); S = null; save();
    }
    function nudge(n, dx, dy) { begin(n); moveTo(dx, dy); end(); }
    function reset() {
      list.forEach(function (n) { n.ox = 0; n.oy = 0; });
      relayout(); conns.forEach(restore); conns.forEach(function (c) { if (c.label) c.label.style.display = ''; });
      base = base0.slice(); resetBtn.disabled = true; save();
    }
    resetBtn.addEventListener('click', function () { reset(); fit(); });
    try {
      var saved = JSON.parse(localStorage.getItem(key) || 'null');
      if (saved) { Object.keys(saved).forEach(function (id) { if (nodes[id]) { nodes[id].ox = saved[id][0]; nodes[id].oy = saved[id][1]; } }); settle(null); }
    } catch (e) {}
    return { nodeFor: nodeFor, begin: begin, moveTo: moveTo, end: end, nudge: nudge };
  })();
  // Fit shows the whole diagram unless that would shrink its text below about 9px; then it fills the
  // view from the top-left corner at that size and the rest is a drag away. Print always fits it all.
  var MIN_PX_PER_UNIT = 0.8;
  function fitAll() { vb = base.slice(); apply(); }
  function fit() {
    var r = canvas.getBoundingClientRect();
    var k = Math.max(base[2] / r.width, base[3] / r.height);
    if (!r.width || k <= 1 / MIN_PX_PER_UNIT) { fitAll(); return; }
    vb = [base[0], base[1], r.width / MIN_PX_PER_UNIT, r.height / MIN_PX_PER_UNIT];
    apply();
  }
  document.querySelectorAll('[data-zoom]').forEach(function (b) {
    b.addEventListener('click', function () { var z = b.getAttribute('data-zoom'); if (z === 'fit') fit(); else zoomAt(z === 'in' ? 0.8 : 1.25); });
  });
  canvas.addEventListener('wheel', function (e) { e.preventDefault(); zoomAt(e.deltaY < 0 ? 0.85 : 1 / 0.85, e.clientX, e.clientY); }, { passive: false });
  // Dragging an item (or a box by its title strip) moves it and everything inside it; dragging anywhere else pans.
  var drag = null, moved = false;
  canvas.addEventListener('pointerdown', function (e) {
    if (e.button !== 0) return;
    var g = e.target.closest ? e.target.closest('.sh,.hdl') : null, n = g ? Layout.nodeFor(g) : null;
    drag = { x: e.clientX, y: e.clientY, vb: vb.slice(), id: e.pointerId, node: n };
    moved = false;
  });
  canvas.addEventListener('pointermove', function (e) {
    if (!drag) return;
    var dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (!moved && Math.abs(dx) + Math.abs(dy) < 5) return;
    var k = scale();
    if (!moved) {
      moved = true; canvas.classList.add('drag'); try { canvas.setPointerCapture(drag.id); } catch (err) {}
      if (drag.node) Layout.begin(drag.node);
    }
    if (drag.node) Layout.moveTo(dx * k, dy * k);
    else { vb = [drag.vb[0] - dx * k, drag.vb[1] - dy * k, vb[2], vb[3]]; apply(); }
  });
  function endDrag() {
    if (drag && drag.node && moved) Layout.end();
    drag = null; canvas.classList.remove('drag');
  }
  canvas.addEventListener('pointerup', endDrag);
  canvas.addEventListener('pointercancel', endDrag);
  canvas.addEventListener('keydown', function (e) {
    var k = scale() * 60, map = { ArrowLeft: [-k, 0], ArrowRight: [k, 0], ArrowUp: [0, -k], ArrowDown: [0, k] };
    var item = e.target.closest ? e.target.closest('.sh') : null;
    if (map[e.key] && e.shiftKey && item && Layout.nodeFor(item)) {
      // Shift and an arrow key move the focused item a grid step at a time.
      var m = { ArrowLeft: [-16, 0], ArrowRight: [16, 0], ArrowUp: [0, -16], ArrowDown: [0, 16] }[e.key];
      Layout.nudge(Layout.nodeFor(item), m[0], m[1]); e.preventDefault(); return;
    }
    if (map[e.key] && e.target === canvas) { vb[0] += map[e.key][0]; vb[1] += map[e.key][1]; apply(); e.preventDefault(); }
    else if (e.key === '+' || e.key === '=') { zoomAt(0.8); e.preventDefault(); }
    else if (e.key === '-' || e.key === '_') { zoomAt(1.25); e.preventDefault(); }
    else if (e.key === '0') { fit(); e.preventDefault(); }
  });
  window.addEventListener('beforeprint', fitAll);
  fit();

  // Layers
  document.querySelectorAll('input[data-layer]').forEach(function (c) {
    c.addEventListener('change', function () { canvas.classList.toggle('off-' + c.getAttribute('data-layer'), !c.checked); });
  });

  // Click to trace
  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; }
  function facts(dl, label, value) { if (!value) return; dl.appendChild(el('dt', '', label)); dl.appendChild(el('dd', '', value)); }
  function pathBlock(title, p) {
    var f = document.createDocumentFragment();
    f.appendChild(el('h5', '', title));
    f.appendChild(el('div', 'cls', p.cls + (p.outside ? ' (partly outside scope)' : '')));
    if (p.summary) f.appendChild(el('div', 'muted', p.summary));
    var dl = el('dl');
    facts(dl, 'Next hop', p.hop);
    facts(dl, 'Route', p.route);
    facts(dl, 'NSG', p.nsg);
    f.appendChild(dl);
    if (p.hops.length) {
      var ol = el('ol');
      p.hops.forEach(function (h) { var li = el('li', '', h.label + (h.ext ? ' (outside scope)' : '')); if (h.detail) li.appendChild(el('div', 'muted', h.detail)); ol.appendChild(li); });
      f.appendChild(ol);
    }
    return f;
  }
  var current = null;
  function clear() {
    current = null; canvas.classList.remove('sel');
    canvas.querySelectorAll('.sn.cur,.cn.on').forEach(function (n) { n.classList.remove('cur', 'on'); });
    side.innerHTML = placeholder;
    unfocus();
  }
  // Click highlighting, the same rules as the app (DiagramFocus): an item and all its lines, or one line and both its ends.
  var shapes = {};
  canvas.querySelectorAll('.sh').forEach(function (n) { shapes[n.getAttribute('data-id')] = n; });
  function unfocus() {
    canvas.classList.remove('foc', 'line');
    canvas.querySelectorAll('.cn.hl,.sh.lit,.sh.fx').forEach(function (n) { n.classList.remove('hl', 'lit', 'fx'); });
  }
  function light(id) {
    var n = shapes[id]; if (!n) return;
    n.classList.add('lit');
    var p = n.getAttribute('data-subnet'); if (p && shapes[p]) shapes[p].classList.add('lit');
  }
  function focusOn(kind, id) {
    unfocus();
    var lines = canvas.querySelectorAll('.cn'), hit = [];
    if (kind === 'line') {
      lines.forEach(function (n) { if (n.getAttribute('data-id') === id) hit.push(n); });
      // An inbound DNAT line brings its whole path to the end point, as in the app (DiagramFocus.ForConnector).
      var c = hit[0];
      if (c && c.getAttribute('data-layer') === 'Inbound') {
        var rule = c.getAttribute('data-rule');
        lines.forEach(function (n) {
          if (n === c || n.getAttribute('data-layer') !== 'Inbound') return;
          var r = n.getAttribute('data-rule');
          if (rule ? r === rule : !r && (n.getAttribute('data-from') === c.getAttribute('data-to') || n.getAttribute('data-to') === c.getAttribute('data-from'))) hit.push(n);
        });
      }
    } else {
      var n = shapes[id]; if (!n) return;
      var k = n.getAttribute('data-kind'), inside = {}; inside[id] = 1;
      Object.keys(shapes).forEach(function (x) { if (shapes[x].getAttribute('data-subnet') === id || shapes[x].getAttribute('data-gateway') === id) inside[x] = 1; });
      var path = k === 'Subnet' ? id : (k === 'Workload' || k === 'ExposedNic') ? n.getAttribute('data-subnet') : '';
      lines.forEach(function (l) {
        var subs = (l.getAttribute('data-subnets') || '').split(' ');
        if (inside[l.getAttribute('data-from')] || inside[l.getAttribute('data-to')] || (path && l.getAttribute('data-layer') !== 'Peering' && subs.indexOf(path) >= 0)) hit.push(l);
      });
      n.classList.add('fx'); light(id);
      // A firewall or gateway and the subnet that hosts it light each other up.
      if (n.getAttribute('data-host')) light(n.getAttribute('data-host'));
      Object.keys(shapes).forEach(function (x) { if (shapes[x].getAttribute('data-host') === id) light(x); });
    }
    hit.forEach(function (l) { l.classList.add('hl'); light(l.getAttribute('data-from')); light(l.getAttribute('data-to')); });
    canvas.classList.add('foc'); canvas.classList.toggle('line', kind === 'line');
  }
  function activate(t) {
    var ln = t.closest ? t.closest('.cn') : null, sh = t.closest ? t.closest('.sh') : null;
    if (ln) { focusOn('line', ln.getAttribute('data-id')); return true; }
    if (!sh) return false;
    var id = sh.getAttribute('data-id'), sub = sh.getAttribute('data-kind') === 'Subnet' ? id : sh.getAttribute('data-subnet');
    if (sub && D.subnets[sub] && (sh.getAttribute('data-kind') === 'Subnet' || sh.getAttribute('data-kind') === 'Workload' || sh.getAttribute('data-kind') === 'ExposedNic')) select(sub);
    focusOn('shape', id);
    return true;
  }
  function select(id) {
    var s = D.subnets[id];
    if (!s) return;
    current = id; canvas.classList.add('sel');
    canvas.querySelectorAll('.sn').forEach(function (n) { n.classList.toggle('cur', n.getAttribute('data-id') === id); });
    canvas.querySelectorAll('.cn').forEach(function (n) {
      var subs = (n.getAttribute('data-subnets') || '').split(' ');
      n.classList.toggle('on', n.getAttribute('data-layer') === 'Peering' || subs.indexOf(id) >= 0);
    });
    side.innerHTML = '';
    var close = el('button', 'btn x', 'Clear'); close.type = 'button'; close.addEventListener('click', clear);
    side.appendChild(close);
    side.appendChild(el('h4', '', s.name));
    side.appendChild(el('div', 'muted mono', s.prefix));
    var dl = el('dl'); facts(dl, 'VNet', s.vnet); facts(dl, 'Subscription', s.sub);
    facts(dl, 'Routes', s.verified ? 'Effective (read from a NIC)' : 'Computed');
    if (s.note) facts(dl, 'Check', s.note);
    side.appendChild(dl);
    side.appendChild(pathBlock('Internet', s.internet));
    side.appendChild(pathBlock('On-premises', s.onprem));
    if (s.eastwest.length) {
      side.appendChild(el('h5', '', 'East-west'));
      var ul = el('ol');
      s.eastwest.forEach(function (e) { var li = el('li', '', e.remote); li.appendChild(el('div', 'muted', e.summary + (e.outside ? ' (partly outside scope)' : ''))); ul.appendChild(li); });
      side.appendChild(ul);
    }
    if (s.paas.length) {
      side.appendChild(el('h5', '', 'Azure PaaS'));
      var pl = el('ol');
      s.paas.forEach(function (x) { pl.appendChild(el('li', x.bypass ? 'warn' : '', x.summary + (x.bypass ? ' (skips the firewall)' : ''))); });
      side.appendChild(pl);
    }
  }
  canvas.addEventListener('click', function (e) {
    if (moved) { moved = false; return; }
    if (!activate(e.target)) { if (current) clear(); else unfocus(); }
  });
  canvas.addEventListener('keydown', function (e) {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.closest && e.target.closest('.sh')) { e.preventDefault(); activate(e.target); }
  });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { if (current) clear(); else unfocus(); } });
  document.querySelectorAll('[data-trace]').forEach(function (b) {
    b.addEventListener('click', function () { show(document.getElementById('t-diagram')); select(b.getAttribute('data-trace')); focusOn('shape', b.getAttribute('data-trace')); canvas.focus(); });
  });
})();
""";
}
