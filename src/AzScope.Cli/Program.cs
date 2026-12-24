using AzScope.Core.Access;
using AzScope.Core.Analysis;
﻿using AzScope.Core.Auth;
using AzScope.Core.Discovery;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Offline;
using AzScope.Core.Sample;

// Headless mode: same engine as the desktop app, producing the snapshot and exports without UI.
return await Cli.RunAsync(args);

static class Cli
{
    const string Usage = """
        AzScope CLI: reads Azure network configuration as you (delegated sign-in) and exports it.

        Usage:
          azs scan   [--subscription <id>] [--subscriptions <id,id>] [--tenant <id>]
                     [--auth auto|cli|powershell|browser|devicecode] [--client-id <public client id>]
                     [--effective] [--follow-references] [--resume <checkpoint.json>] [--encrypt]
                     --out <snapshot.json> [export options]
          azs export --in <snapshot.json> [export options]
          azs refresh --in <snapshot.json> (--subnet <subnet id> | --ids <id,id>) --out <snapshot.json>
                                              Re-read resources from ARM when Resource Graph lags
          azs sample --out <snapshot.json> [export options]
          azs diff   --old <earlier.json> --new <later.json> [--csv <changes.csv>]
                                              What changed between two snapshots
          azs reach  --in <snapshot.json> --from <subnet> --to <ip|Internet> [--port 443] [--proto tcp|udp|icmp|any]
                     [--source-ip <ip>]       Can this subnet reach that address, and what decides it?
          azs exposure --in <snapshot.json> [--only-unfiltered]
                                              Every inbound path from the internet, and what admits it
          azs pack --in <snapshot.json> --out <review.zip> [--redact] [--guardrails-off <rule,rule>]
                                              Design-review pack: diagrams, CSVs and a summary in one zip
          azs ip --in <snapshot.json> [--check <cidr>]
                                              Subnet use, free ranges per VNet, overlaps; --check a proposed prefix
          azs orphans --in <snapshot.json>    Unused public IPs, NSGs, route tables, subnets and gateways, with rough cost
          azs guardrails --in <snapshot.json> [--off <rule,rule>] [--csv <guardrails.csv>]
                                              Landing-zone checks per subscription (exit 7 when any fail)
          azs identity scan [--scope all|tenant|resources] [--subscription <id> | --subscriptions <id,id> | --management-group <id>]
                     [--into <existing.identity.json>] [--no-resources] [--no-pim-sign-in] [--tenant <id>] [--auth ...] --out <name.identity.json> [--encrypt] [identity export options]
                                              Identity scan, separate from the network: Azure RBAC down to each resource,
                                              Entra roles, PIM, Conditional Access and the least-privilege review.
                                              --no-resources skips listing resource groups and resources
                                              --no-pim-sign-in never signs in to Microsoft Graph Command Line Tools to
                                              read PIM eligibility the az CLI token can't (tried only if already consented)
          azs identity import --in <access-collection.zip> --out <name.identity.json> [--encrypt] [identity export options]
                                              Turn what collect-access.ps1 collected into an identity snapshot
          azs identity tenants [--auth ...]   List the tenants your sign-in belongs to. Scan each with
                                              azs identity scan --scope tenant --tenant <id> --out <tenant>.identity.json
          azs identity report --in <name.identity.json> [identity export options]
                                              Findings of an identity snapshot (exit 9 when any is high risk)
          azs role   --out <role.json>        Write the optional custom role definition
          azs collect-script --out <collect.ps1> [--subscription <id> | --subscriptions <id,id>]
                     [--effective] [--follow-references] [--module network|access]
                                              Offline mode: a read-only Azure CLI script to run in your tenant
          azs import --in <collection.zip> --out <snapshot.json> [--encrypt] [export options]
                                              Offline mode: turn what collect-network.ps1 collected into a snapshot

        Export options:
          --vsdx <file>    Visio diagram, a page per subscription and a layer per path type
          --drawio <file>  draw.io diagram
          --svg <file>     Diagram image
          --html <file>    Interactive HTML (one file, opens offline)
          --csv <folder>   One CSV per table (egress, routes, firewall rules, findings)

        Identity export options:
          --csv <folder>   One CSV per table (role assignments, Entra roles, findings)
          --html <file>    The identity report (assignments, roles and findings), one file
          --entra-report <file>
                           The Entra role report: each user's Entra roles and the minimum role they need, one HTML file

        --subscription scans exactly one subscription (by id) and never lists other subscriptions
        or tenants. Resources it references elsewhere appear as external placeholders.

        --encrypt saves the snapshot (and any checkpoint) encrypted with Windows DPAPI, so only your
        Windows account on this machine can open it. Encrypted snapshots open like plain ones.

        reach checks one flow against a saved snapshot, hop by hop: NSGs, routes, firewall rules and
        peerings. It never calls Azure. --from takes a subnet id, a subnet name, or vnet/subnet. Each hop
        says whether it was confirmed from Azure's effective state or inferred from configuration.
        Exit code 0 means allowed, 5 blocked and 6 that the snapshot can't tell.

        guardrails checks the snapshot against landing-zone rules (egress, mgmt, nsg, onprem, pip, dns),
        per subscription. --off hides rules by id; it only changes this report, never Azure.

        Offline mode needs no connection from AzScope to your tenant. The script runs on its own
        (each release also publishes it as collect-network.ps1), and the options above become its
        defaults; it also takes -Subscription, -Subscriptions, -EffectiveState and -FollowReferences. It is a
        PowerShell 7 script that uses only read-only Azure CLI commands (az rest GET, one Resource Graph
        query, and the effective-route reads with --effective). Run it where az is signed in, such as
        Azure Cloud Shell. It writes a zip. import replays that zip through the same discovery code as a
        live scan, so the snapshot, diagram and analysis match. VPN shared keys are never collected.

        Identity is scanned, saved and opened apart from the network. identity scan reads role assignments
        at, above and below each subscription, role definitions and PIM, plus Entra roles and Conditional
        Access from Microsoft Graph, with GET only and your own sign-in (no app registration). A refused read
        becomes a warning. It saves its own file (*.identity.json); network snapshots never hold identity data.
        collect-script --module access writes collect-access.ps1, which runs on its own (-Subscription,
        -Subscriptions, -SkipDirectory) and imports with azs identity import.

        If a sign-in expires part way through a scan, azs saves what it has read to a checkpoint
        file next to --out and exits with code 4. Sign in again and add --resume <file> to carry on.
        """;

    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help") { Console.WriteLine(Usage); return 0; }
        var cmd = args[0];
        if (cmd == "identity") return await IdentityAsync(args.Skip(1).ToArray());
        var opts = Parse(args.Skip(1).ToArray());
        try
        {
            Snapshot snap;
            switch (cmd)
            {
                case "scan":
                    snap = await ScanAsync(opts);
                    break;
                case "export":
                    snap = await Snapshot.LoadAsync(Required(opts, "in"));
                    break;
                case "refresh":
                    snap = await RefreshAsync(opts);
                    break;
                case "sample":
                    snap = SampleEstate.Create();
                    break;
                case "diff":
                    return await DiffAsync(opts);
                case "reach":
                    return await ReachAsync(opts);
                case "exposure":
                    return await ExposureAsync(opts);
                case "pack":
                {
                    var src = await Snapshot.LoadAsync(Required(opts, "in"));
                    await ReviewPack.WriteAsync(src, Required(opts, "out"), new ReviewPackOptions
                    {
                        Redact = opts.ContainsKey("redact"),
                        GuardrailsOff = opts.TryGetValue("guardrails-off", out var gOff) ? gOff.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) : [],
                    }, Console.WriteLine);
                    return 0;
                }
                case "ip":
                    return await IpAsync(opts);
                case "orphans":
                    return await OrphansAsync(opts);
                case "guardrails":
                    return await GuardrailsAsync(opts);
                case "access":
                    Console.Error.WriteLine("azs access is now azs identity: identity scan, identity import and identity report. Identity has its own file, apart from the network snapshot.");
                    return 2;
                case "collect-script" when opts.GetValueOrDefault("module", "network").Equals("access", StringComparison.OrdinalIgnoreCase):
                {
                    var target = Required(opts, "out");
                    await File.WriteAllTextAsync(target, AccessCollectionScript.PowerShell(), new System.Text.UTF8Encoding(false));
                    Console.WriteLine($"Wrote {target}. It runs on its own. Read it, then run it with PowerShell 7 where the Azure CLI is signed in:");
                    Console.WriteLine($"  pwsh ./{Path.GetFileName(target)} -Subscription <id>   (or -Subscriptions <id>,<id>; -SkipDirectory to skip Microsoft Graph)");
                    Console.WriteLine("Then: azs identity import --in <the zip it writes> --out name.identity.json");
                    foreach (var limit in AccessCollectionScript.Limits) Console.WriteLine($"note: {limit}");
                    return 0;
                }
                case "collect-script":
                {
                    var script = CollectionScript.PowerShell(new CollectionScriptOptions
                    {
                        Subscription = opts.GetValueOrDefault("subscription"),
                        Subscriptions = opts.TryGetValue("subscriptions", out var many) ? many.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList() : [],
                        EffectiveState = opts.ContainsKey("effective"),
                        FollowReferences = opts.ContainsKey("follow-references"),
                    });
                    var target = Required(opts, "out");
                    await File.WriteAllTextAsync(target, script, new System.Text.UTF8Encoding(false));
                    Console.WriteLine($"Wrote {target}. Read it, then run it with PowerShell 7 where the Azure CLI is signed in (Azure Cloud Shell works):");
                    Console.WriteLine($"  pwsh ./{Path.GetFileName(target)}   (options: -Subscription <id>, -Subscriptions <id>,<id>, -EffectiveState, -FollowReferences)");
                    Console.WriteLine("Then: azs import --in <the zip it writes> --out snapshot.json");
                    foreach (var limit in CollectionScript.Limits) Console.WriteLine($"note: {limit}");
                    return 0;
                }
                case "import":
                    Required(opts, "out");
                    if (opts.ContainsKey("into"))
                        throw new ArgumentException("--into is gone: identity has its own file now. Use azs identity import --in <access-collection.zip> --out name.identity.json.");
                    snap = await OfflineImport.ImportAsync(Required(opts, "in"), new Progress<string>(m => Console.Error.WriteLine(m)));
                    Console.Error.WriteLine($"note: {Required(opts, "in")} holds the raw collection. Delete it once you've checked the snapshot" +
                        (opts.ContainsKey("encrypt") ? "." : ", or import again with --encrypt so the snapshot is saved encrypted."));
                    break;
                case "role":
                    await File.WriteAllTextAsync(Required(opts, "out"), RoleDefinition.Json);
                    Console.WriteLine($"Wrote {opts["out"]}");
                    return 0;
                default:
                    Console.Error.WriteLine($"Unknown command {cmd}.\n\n{Usage}");
                    return 2;
            }
            if (opts.TryGetValue("out", out var outPath) && cmd != "export")
            {
                await snap.SaveAsync(outPath, encrypt: opts.ContainsKey("encrypt"));
                Console.WriteLine($"Snapshot: {outPath}");
            }
            await Exporter.WriteAsync(snap, new ExportRequest
            {
                Vsdx = opts.GetValueOrDefault("vsdx"), Drawio = opts.GetValueOrDefault("drawio"), Svg = opts.GetValueOrDefault("svg"),
                Html = opts.GetValueOrDefault("html"), CsvFolder = opts.GetValueOrDefault("csv"),
            }, Console.WriteLine);
            foreach (var w in snap.Meta.Warnings) Console.Error.WriteLine($"warning: {w}");
            PrintSummary(snap);
            return 0;
        }
        catch (ScanPausedException ex)
        {
            Console.Error.WriteLine($"paused: {ex.Message}");
            return 4;
        }
        catch (Exception ex) when (ex is ArgumentException or ArmException or ScopeViolationException or ReadOnlyViolationException
                                   or Azure.Identity.AuthenticationFailedException or Azure.Identity.CredentialUnavailableException or InvalidOperationException
                                   or InvalidDataException or FileNotFoundException or DirectoryNotFoundException)
        {
            Console.Error.WriteLine($"error: {DelegatedCredential.CleanMessage(ex.Message)}");
            if (ex.Message.Contains("AADSTS", StringComparison.Ordinal))
                Console.Error.WriteLine("hint: a Conditional Access policy may block this sign-in method. Try --auth browser on a managed device.");
            return 1;
        }
    }

    static async Task<int> ReachAsync(Dictionary<string, string> o)
    {
        var snap = await Snapshot.LoadAsync(Required(o, "in"));
        var index = new NetworkIndex(snap.Inventory);
        var from = Required(o, "from");
        var subnet = FindSubnet(index, from);
        var port = o.TryGetValue("port", out var ps) ? int.TryParse(ps, out var pn) && pn is >= 0 and <= 65535 ? pn : throw new ArgumentException($"--port {ps} is not a port number.") : 443;
        var r = new ReachabilityChecker(index).Check(new ReachQuery(subnet.Id, Required(o, "to"), o.GetValueOrDefault("proto", "tcp"), port, o.GetValueOrDefault("source-ip")));

        Console.WriteLine($"{r.VerdictText}: {r.Headline}");
        if (r.Hops.Count > 0) Console.WriteLine($"{r.EvidenceSummary}\n");
        int n = 0;
        foreach (var h in r.Hops)
        {
            Console.WriteLine($"  {++n}. {h.Title}  [{h.Verdict}, {h.Evidence.ToString().ToLowerInvariant()}]");
            Console.WriteLine($"     {h.Detail}{(h.Reference.Length > 0 ? $"  ({h.Reference})" : "")}");
        }
        if (r.Summary.Length > 0) Console.WriteLine($"\n{r.Summary}");
        Console.WriteLine("Checked against the saved snapshot. Nothing was sent to or changed in Azure.");
        return r.Verdict switch { ReachVerdict.Allowed or ReachVerdict.AllowedBypassesFirewall => 0, ReachVerdict.Blocked => 5, _ => 6 };
    }

    static async Task<int> ExposureAsync(Dictionary<string, string> o)
    {
        var snap = await Snapshot.LoadAsync(Required(o, "in"));
        var analyzer = new ExposureAnalyzer(new NetworkIndex(snap.Inventory));
        var all = analyzer.Run();
        var list = o.ContainsKey("only-unfiltered") ? all.Where(e => e.Unfiltered).ToList() : all;
        Console.WriteLine(ExposureAnalyzer.Summary(all));
        foreach (var e in list)
        {
            Console.WriteLine($"\n  [{e.Risk}] {e.Entry}{(e.PublicIp.Length > 0 ? $" {e.PublicIp}" : "")} → {e.Target}, ports {e.Ports}");
            Console.WriteLine($"     In front: {e.InFront} · NSG: {e.NsgRule} · {e.Evidence.ToString().ToLowerInvariant()}");
            Console.WriteLine($"     {e.Why}");
        }
        if (analyzer.Notes.Count > 0) Console.WriteLine("\nNot exposed:");
        foreach (var n in analyzer.Notes) Console.WriteLine($"  {n}");
        Console.WriteLine("\nBuilt from public IPs, load balancer rules, Application Gateways, firewall DNAT rules and NSG inbound rules in the snapshot. Nothing was sent to or changed in Azure.");
        return 0;
    }

    static async Task<int> IpAsync(Dictionary<string, string> o)
    {
        var snap = await Snapshot.LoadAsync(Required(o, "in"));
        var planner = new IpPlanner(new NetworkIndex(snap.Inventory));
        if (o.TryGetValue("check", out var proposed))
        {
            var conflicts = planner.Check(proposed);
            if (conflicts.Count == 0) { Console.WriteLine($"{proposed} is free: it overlaps nothing in this snapshot (VNets, peered ranges, on-premises, Virtual WAN hubs)."); return 0; }
            Console.WriteLine($"{proposed} overlaps {conflicts.Count} range{(conflicts.Count == 1 ? "" : "s")}:");
            foreach (var c in conflicts) Console.WriteLine($"  {c.Prefix}  {c.Kind}: {c.Name}");
            return 8;
        }
        Console.WriteLine("Subnet use (Azure keeps 5 addresses in each subnet):");
        foreach (var u in planner.Usage())
            Console.WriteLine($"  {u.Percent,5:0.0}%  {u.Vnet}/{u.Subnet} {u.Prefix}: {u.Used} of {u.Usable} used{(u.Evidence == Evidence.Inferred ? " (from NICs only)" : "")}");
        Console.WriteLine("\nFree ranges:");
        foreach (var g in planner.FreeRanges().GroupBy(f => (f.Vnet, f.VnetPrefix)))
            Console.WriteLine($"  {g.Key.Vnet} {g.Key.VnetPrefix}: {string.Join(", ", g.Select(f => f.Prefix))}");
        var overlaps = planner.Overlaps();
        Console.WriteLine(overlaps.Count == 0 ? "\nNo overlapping ranges." : "\nOverlaps:");
        foreach (var x in overlaps) Console.WriteLine($"  {x.A} {x.APrefix} and {x.B} {x.BPrefix}{(x.Breaks ? " (breaks routing today)" : "")}. {x.Why}");
        return 0;
    }

    static async Task<int> OrphansAsync(Dictionary<string, string> o)
    {
        var snap = await Snapshot.LoadAsync(Required(o, "in"));
        var list = new OrphanFinder(new NetworkIndex(snap.Inventory)).Run();
        Console.WriteLine(OrphanFinder.Summary(list));
        foreach (var x in list)
            Console.WriteLine($"\n  {x.Kind}: {x.Name} ({x.SubscriptionName}){(x.MonthlyUsd > 0 ? $", about ${x.MonthlyUsd:0.00} a month at list price" : "")}\n     {x.Why}");
        if (list.Any(x => x.MonthlyUsd > 0)) Console.WriteLine($"\n{OrphanFinder.PriceNote}");
        Console.WriteLine("Nothing was deleted or changed in Azure. This only reports.");
        return 0;
    }

    static async Task<int> GuardrailsAsync(Dictionary<string, string> o)
    {
        var snap = await Snapshot.LoadAsync(Required(o, "in"));
        var off = o.TryGetValue("off", out var x) ? x.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) : [];
        var unknown = off.Where(id => !GuardrailEvaluator.Rules.Any(r => r.Id.Equals(id, StringComparison.OrdinalIgnoreCase))).ToList();
        if (unknown.Count > 0) throw new ArgumentException($"Unknown rule {string.Join(", ", unknown)}. Rules: {string.Join(", ", GuardrailEvaluator.Rules.Select(r => r.Id))}.");
        var report = new GuardrailEvaluator(new NetworkIndex(snap.Inventory)).Run(snap.Paths, off);
        Console.WriteLine(report.Summary);
        foreach (var r in report.Enabled)
        {
            Console.WriteLine($"\n  {r.Rule.Title} ({r.Rule.Id})");
            foreach (var c in r.Cells)
            {
                Console.WriteLine($"     {Csv.StatusText(c.Status),-5} {c.SubscriptionName}{(c.Note.Length > 0 ? $" · {c.Note}" : "")}");
                foreach (var f in c.Failures) Console.WriteLine($"           {f.Resource}: {f.What}. {f.Why}");
            }
        }
        if (off.Length > 0) Console.WriteLine($"\nTurned off: {string.Join(", ", off)}");
        if (o.TryGetValue("csv", out var csv))
        {
            await File.WriteAllTextAsync(csv, Csv.Guardrails(snap, off));
            Console.WriteLine($"CSV: {csv}");
        }
        Console.WriteLine("\nEvaluated against the snapshot only. Nothing was sent to or changed in Azure.");
        return report.AnyFailing ? 7 : 0;
    }

    /// <summary>A subnet by id, by "vnet/subnet", or by a name that is unique in the snapshot.</summary>
    static Subnet FindSubnet(NetworkIndex index, string text)
    {
        if (index.Subnets.TryGetValue(text, out var byId)) return byId;
        var parts = text.Split('/', 2);
        var matches = index.Subnets.Values.Where(s => parts.Length == 2
            ? s.Name.Equals(parts[1], StringComparison.OrdinalIgnoreCase) && ResourceIds.NameOf(s.VnetId).Equals(parts[0], StringComparison.OrdinalIgnoreCase)
            : s.Name.Equals(text, StringComparison.OrdinalIgnoreCase)).ToList();
        return matches.Count switch
        {
            1 => matches[0],
            0 => throw new ArgumentException($"No subnet called {text} in this snapshot."),
            _ => throw new ArgumentException($"{matches.Count} subnets are called {text}. Use vnet/subnet, one of: {string.Join(", ", matches.Select(m => $"{ResourceIds.NameOf(m.VnetId)}/{m.Name}"))}."),
        };
    }

    static async Task<Snapshot> ScanAsync(Dictionary<string, string> o)
    {
        var mode = o.GetValueOrDefault("auth", "auto") switch
        {
            "cli" => AuthMode.AzureCli,
            "powershell" => AuthMode.AzurePowerShell,
            "browser" => AuthMode.InteractiveBrowser,
            "devicecode" => AuthMode.DeviceCode,
            _ => AuthMode.Auto,
        };
        var auth = new AuthOptions { Mode = mode, TenantId = o.GetValueOrDefault("tenant"), InteractivePrompt = m => Console.Error.WriteLine(m) };
        if (o.TryGetValue("client-id", out var cid)) auth.ClientId = cid;
        var credential = DelegatedCredential.Create(auth);
        var single = o.GetValueOrDefault("subscription");
        using var arm = new ArmClient(credential, single);
        var progress = new Progress<string>(m => Console.Error.WriteLine($"  {m}"));
        var svc = new DiscoveryService(arm, progress);
        var scanOptions = new ScanOptions
        {
            SingleSubscription = single,
            SubscriptionIds = o.TryGetValue("subscriptions", out var list) ? list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList() : [],
            TenantId = auth.TenantId,
            IncludeEffectiveState = o.ContainsKey("effective"),
            FollowReferences = o.ContainsKey("follow-references"),
            AuthDescription = DelegatedCredential.Describe(mode),
        };
        var resume = o.TryGetValue("resume", out var resumePath) ? await ScanCheckpoint.LoadAsync(resumePath) : null;
        Snapshot snap;
        try
        {
            snap = await svc.ScanAsync(scanOptions, resume: resume);
        }
        catch (ScanInterruptedException ex)
        {
            // Keep what was read so far next to the snapshot the user asked for; it is as sensitive as the snapshot.
            var cpPath = resumePath ?? (o.TryGetValue("out", out var outPath) ? Path.ChangeExtension(outPath, ".checkpoint.json") : "azscope-scan.checkpoint.json");
            await ex.Checkpoint.SaveAsync(cpPath, encrypt: o.ContainsKey("encrypt"));
            throw new ScanPausedException($"{DelegatedCredential.CleanMessage(ex.InnerException?.Message ?? ex.Message)}\n" +
                $"The scan got this far: {ex.Checkpoint.Describe()}. Saved to {cpPath}.\n" +
                $"Sign in again, then run the same command with --resume {cpPath} to carry on.");
        }
        if (resumePath is not null) File.Delete(resumePath);
        FallthroughCredential.Describe(credential, snap);
        return snap;
    }

    /// <summary>
    /// Microsoft Graph Command Line Tools, for PIM eligibility when the main sign-in can't read it. Tried only where the
    /// tenant already consented to a read permission for it (so no consent prompt); --no-pim-sign-in turns it off.
    /// </summary>
    static Func<IReadOnlyList<string>, GraphClient> PimClient(AuthOptions auth)
    {
        var tools = DelegatedCredential.GraphToolsOptions(auth);
        tools.InteractivePrompt = m => Console.Error.WriteLine($"  {m} Signing in to Microsoft Graph Command Line Tools to read PIM eligible roles, which the Azure CLI sign-in can't.");
        var credential = DelegatedCredential.Create(tools);
        return scopes => new GraphClient(credential, auth.TenantId, scopes: scopes);
    }

    static AuthOptions AuthFrom(Dictionary<string, string> o)
    {
        var mode = o.GetValueOrDefault("auth", "auto") switch
        {
            "cli" => AuthMode.AzureCli,
            "powershell" => AuthMode.AzurePowerShell,
            "browser" => AuthMode.InteractiveBrowser,
            "devicecode" => AuthMode.DeviceCode,
            _ => AuthMode.Auto,
        };
        var auth = new AuthOptions { Mode = mode, TenantId = o.GetValueOrDefault("tenant"), InteractivePrompt = m => Console.Error.WriteLine(m) };
        if (o.TryGetValue("client-id", out var cid)) auth.ClientId = cid;
        return auth;
    }

    /// <summary>azs identity scan|import|report: identity is scanned, saved and reported apart from the network.</summary>
    static async Task<int> IdentityAsync(string[] args)
    {
        var sub = args.Length > 0 && !args[0].StartsWith("--") ? args[0] : "";
        var o = Parse(args.Skip(sub.Length > 0 ? 1 : 0).ToArray());
        IdentitySnapshot id;
        switch (sub)
        {
            case "scan":
            {
                Required(o, "out");
                var auth = AuthFrom(o);
                var credential = DelegatedCredential.Create(auth);
                var single = o.GetValueOrDefault("subscription");
                using var arm = new ArmClient(credential, single);
                using var graph = new GraphClient(credential, auth.TenantId);
                var progress = new Progress<string>(m => Console.Error.WriteLine($"  {m}"));
                var only = o.TryGetValue("subscriptions", out var list) ? list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList() : [];
                // --scope tenant: Entra roles, PIM and Conditional Access only (tenant-wide, no subscription read).
                // --scope resources: Azure RBAC only, for the subscriptions or --management-group given.
                var scope = (o.GetValueOrDefault("scope") ?? "all").ToLowerInvariant();
                if (scope is not ("all" or "tenant" or "resources")) { Console.Error.WriteLine("--scope is tenant, resources or all."); return 2; }
                if (scope == "all" && o.ContainsKey("into")) { Console.Error.WriteLine("--into updates one half: use it with --scope tenant or --scope resources."); return 2; }
                var mg = o.GetValueOrDefault("management-group");
                var discovery = new AccessDiscovery(arm, null, progress);
                var targets = scope == "tenant" ? []
                    : mg is { Length: > 0 } ? await discovery.ResolveManagementGroupAsync(mg, auth.TenantId, default)
                    : await discovery.ResolveTargetsAsync(single, only, auth.TenantId, default);
                id = await AccessDiscovery.ScanAsync(arm, targets, () => new GraphDirectory(graph) { PimClient = o.ContainsKey("no-pim-sign-in") ? null : PimClient(auth) }, progress, entra: scope == "resources" ? null : () => new EntraDiscovery(graph) { PimClient = o.ContainsKey("no-pim-sign-in") ? null : PimClient(auth) },
                    single: single, authMethod: DelegatedCredential.Describe(auth.Mode), entraTenant: auth.TenantId, readResources: !o.ContainsKey("no-resources"));
                // --into: replace only this half of an existing identity snapshot (same tenant), keeping the other.
                if (o.GetValueOrDefault("into") is { Length: > 0 } into && scope != "all")
                    id = IdentityMerge.Merge(await IdentitySnapshot.LoadAsync(into), id, scope == "tenant" ? IdentityHalf.Entra : IdentityHalf.Resources);
                break;
            }
            case "import":
                Required(o, "out");
                id = await OfflineImport.ImportIdentityAsync(Required(o, "in"), new Progress<string>(m => Console.Error.WriteLine(m)));
                Console.Error.WriteLine($"note: {o["in"]} holds the raw collection. Delete it once you've checked the identity snapshot.");
                break;
            case "report":
                id = await IdentitySnapshot.LoadAsync(Required(o, "in"));
                break;
            case "tenants":
            {
                // The tenants the sign-in belongs to, to scan each with --scope tenant --tenant <id>.
                using var arm = new ArmClient(DelegatedCredential.Create(AuthFrom(o)), null);
                foreach (var t in await AzureTenants.ListAsync(arm)) Console.WriteLine($"{t.Id}  {t.Label}");
                return 0;
            }
            default:
                Console.Error.WriteLine($"Use azs identity scan, identity import, identity report or identity tenants.\n\n{Usage}");
                return 2;
        }
        if (sub != "report")
        {
            await id.SaveAsync(o["out"], o.ContainsKey("encrypt"));
            Console.WriteLine($"Identity snapshot: {o["out"]}");
        }
        var r = id.Access;
        Console.WriteLine(AccessAnalyzer.Summary(r));
        if (r.Entra is not null) Console.WriteLine($"Entra: {EntraAnalyzer.Summary(r)}");
        Console.WriteLine($"{r.Source} as {r.CollectedBy}, {r.CollectedAt:dd MMM yyyy HH:mm} UTC");
        foreach (var w in id.Meta.Warnings.Concat(r.ResourceNotes())) Console.Error.WriteLine($"warning: {w}");
        foreach (var w in r.EntraNotes()) Console.Error.WriteLine($"warning (Entra): {w}");
        if (sub == "report")
            foreach (var f in r.Findings) Console.WriteLine($"\n  [{f.Severity}] {f.Title} ({f.Code})\n     {f.Detail}");
        if (o.TryGetValue("csv", out var csv)) { await AccessCsv.WriteAsync(r, csv); Console.WriteLine($"CSV: {csv}"); }
        if (o.TryGetValue("html", out var html)) { await File.WriteAllTextAsync(html, AccessHtml.Render(r)); Console.WriteLine($"Identity report: {html}"); }
        if (o.TryGetValue("entra-report", out var roleReport)) { await File.WriteAllTextAsync(roleReport, EntraRoleReport.Render(r)); Console.WriteLine($"Entra role report: {roleReport}"); }
        Console.WriteLine("\nRead-only: nothing was changed in Azure or the directory.");
        return r.Findings.Any(f => f.Severity == Severity.High) ? 9 : 0;
    }

    static async Task<Snapshot> RefreshAsync(Dictionary<string, string> o)
    {
        var snap = await Snapshot.LoadAsync(Required(o, "in"));
        Required(o, "out");
        var ids = o.TryGetValue("subnet", out var subnet) ? DiscoveryService.ResourcesForSubnet(snap.Inventory, subnet)
            : Required(o, "ids").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        var auth = new AuthOptions { TenantId = o.GetValueOrDefault("tenant"), InteractivePrompt = m => Console.Error.WriteLine(m) };
        using var arm = new ArmClient(DelegatedCredential.Create(auth), snap.Meta.Scope.SingleSubscriptionId);
        var notes = await new DiscoveryService(arm, new Progress<string>(m => Console.Error.WriteLine($"  {m}"))).RefreshAsync(snap, ids);
        foreach (var n in notes) Console.WriteLine(n);
        return snap;
    }

    static async Task<int> DiffAsync(Dictionary<string, string> o)
    {
        var before = await Snapshot.LoadAsync(Required(o, "old"));
        var after = await Snapshot.LoadAsync(Required(o, "new"));
        var c = SnapshotDiff.Compare(before, after);
        foreach (var n in c.Notes) Console.Error.WriteLine($"note: {n}");
        Console.WriteLine($"{before.Meta.TakenAt:u} → {after.Meta.TakenAt:u}: {c.Summary}");
        foreach (var x in c.Changes)
            Console.WriteLine($"  {(x.Regression ? "!" : " ")} {x.Kind,-8} {x.Area,-20} {x.Name,-28} {x.Detail}");
        if (o.TryGetValue("csv", out var csv))
        {
            await File.WriteAllTextAsync(csv, SnapshotDiff.ToCsv(c), new System.Text.UTF8Encoding(true));
            Console.WriteLine($"CSV: {csv}");
        }
        // Exit code 3 when something needs review, so scripts can flag it.
        return c.Changes.Any(x => x.Regression) ? 3 : 0;
    }

    static void PrintSummary(Snapshot s)
    {
        Console.WriteLine();
        Console.WriteLine($"{s.Meta.Scope.Describe()} · {s.Inventory.VirtualNetworks.Count} VNets · {s.Paths.Count} subnets · {s.Findings.Count} findings");
        foreach (var p in s.Paths)
            Console.WriteLine($"  {p.SubnetName,-24} {p.Prefix,-18} internet: {p.InternetPath.Summary,-48} on-prem: {p.OnPremisesPath.Summary}");
    }

    static string Required(Dictionary<string, string> o, string key) =>
        o.TryGetValue(key, out var v) ? v : throw new ArgumentException($"--{key} is required.");

    static Dictionary<string, string> Parse(string[] args)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--")) throw new ArgumentException($"Unexpected argument {args[i]}");
            var key = args[i][2..];
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--")) d[key] = args[++i];
            else d[key] = "true";
        }
        return d;
    }
}

sealed class ScanPausedException(string message) : Exception(message);
