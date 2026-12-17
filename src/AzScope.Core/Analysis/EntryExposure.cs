using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// Internet entry points outside the VNet: App Service and Function apps, Container Apps, AKS API servers, API Management
/// gateways and Front Door. Each one reachable from the internet is an Exposure row; the ones with nothing in front of them
/// are findings. Snapshot only: it never calls Azure.
/// </summary>
public static class EntryExposure
{
    /// <summary>How far an app's own public endpoint is open.</summary>
    public enum AppAccess { Private, Open, FrontDoorOnly, Restricted, NotChecked }

    /// <summary>
    /// Why an App Service app is private whatever its access restrictions say, or null. Microsoft Learn ("Azure App Service
    /// access restrictions", App access): with publicNetworkAccess unset, a private endpoint turns public access off; and the
    /// entry point of an app in an ILB App Service Environment is always internal to the VNet.
    /// </summary>
    public static string? PrivateByPlatform(WebEntry w, Inventory inv)
    {
        if (w.IsContainerApp) return null;
        if (w.PublicNetworkAccess.Length == 0 && PrivateEndpoints(w, inv) > 0) return "a private endpoint, which turns public access off when it isn't set";
        if (w.HostingEnvironmentId is { } ase
            && inv.AppServiceEnvironments.FirstOrDefault(e => e.Id.Equals(ase, StringComparison.OrdinalIgnoreCase)) is { Internal: true })
            return "its App Service Environment is internal (ILB)";
        return null;
    }

    /// <summary>
    /// The app's own private endpoints. A slot's are listed on its production site (group id sites-&lt;slot&gt;), and
    /// may also be on the slot's own row.
    /// </summary>
    public static int PrivateEndpoints(WebEntry w, Inventory inv) =>
        w.PrivateEndpointCount + (w.IsSlot && ProductionOf(w, inv) is { } prod && prod.SlotPrivateEndpoints.Contains(w.SlotName, StringComparer.OrdinalIgnoreCase) ? 1 : 0);

    public static (AppAccess Access, string Detail) Evaluate(WebEntry w, Inventory inv)
    {
        if (w.PublicNetworkAccess.Equals("Disabled", StringComparison.OrdinalIgnoreCase)) return (AppAccess.Private, "public network access is off");
        if (PrivateByPlatform(w, inv) is { } why) return (AppAccess.Private, why);
        if (w.IsContainerApp)
        {
            if (!w.ExternalIngress) return (AppAccess.Private, "ingress is internal");
            if (w.EnvironmentId is not null && inv.ContainerAppsEnvironments.FirstOrDefault(e => e.Id.Equals(w.EnvironmentId, StringComparison.OrdinalIgnoreCase)) is { Internal: true })
                return (AppAccess.Private, "its environment is internal");
        }
        if (!w.RulesRead) return (AppAccess.NotChecked, "access restrictions couldn't be read");
        return EvaluateRules(w.Rules, w.DefaultAction);
    }

    /// <summary>
    /// The advanced tool (Kudu, *.scm.azurewebsites.net) site when it has its own restrictions and they leave it open while the
    /// main site isn't: a second internet entry point. Null when the SCM site follows the main site, or nothing more is known.
    /// </summary>
    public static string? ScmOpen(WebEntry w, Inventory inv)
    {
        if (w.IsContainerApp || !w.RulesRead || w.ScmUseMain) return null;
        if (Evaluate(w, inv).Access is AppAccess.Private or AppAccess.Open or AppAccess.NotChecked) return null;
        var (access, detail) = EvaluateRules(w.ScmRules, w.ScmDefaultAction);
        return access == AppAccess.Open ? detail : null;
    }

    private static (AppAccess Access, string Detail) EvaluateRules(List<AccessRule> rules, string defaultAction)
    {
        var allows = rules.Where(r => r.Action.Equals("Allow", StringComparison.OrdinalIgnoreCase)).ToList();
        // App Service lists an "Allow all" rule (ipAddress Any) when there are no restrictions.
        bool anyAll = allows.Any(r => r.Source.Equals("Any", StringComparison.OrdinalIgnoreCase) || PaasExposure.CoversEverything(r.Source));
        var real = allows.Where(r => !r.Source.Equals("Any", StringComparison.OrdinalIgnoreCase) && !PaasExposure.CoversEverything(r.Source)).ToList();
        // Unmatched traffic: the stated default, else denied once any Allow rule exists, else allowed.
        var def = defaultAction is { Length: > 0 } d ? d : real.Count > 0 ? "Deny" : "Allow";
        if (anyAll) return (AppAccess.Open, "an allow rule for any address");
        if (def.Equals("Allow", StringComparison.OrdinalIgnoreCase))
            return (AppAccess.Open, real.Count == 0 ? "no access restrictions" : "access restrictions that still allow unmatched traffic");
        var publicRules = real.Where(r => !r.IsVnet).ToList();
        if (publicRules.Count == 0) return (AppAccess.Private, "only VNet rules");
        if (publicRules.All(r => r.IsServiceTag && r.Source.StartsWith("AzureFrontDoor", StringComparison.OrdinalIgnoreCase)))
            return (AppAccess.FrontDoorOnly, publicRules.All(r => r.HasHeaders) ? "only your Front Door (X-Azure-FDID)" : "any Front Door, of any customer");
        return (AppAccess.Restricted, $"{publicRules.Count} allow rule{(publicRules.Count == 1 ? "" : "s")}");
    }

    private static string AppLabel(WebEntry w) => w.IsContainerApp ? "Container app"
        : (w.Kind.Contains("functionapp", StringComparison.OrdinalIgnoreCase) ? "Function app" : "App Service app") + (w.IsSlot ? " deployment slot" : "");

    /// <summary>A deployment slot's production site, when it was read.</summary>
    public static WebEntry? ProductionOf(WebEntry slot, Inventory inv) => slot.ParentSiteId is { } parent
        ? inv.WebApps.FirstOrDefault(w => w.Id.Equals(parent, StringComparison.OrdinalIgnoreCase)) : null;

    /// <summary>For a slot open to the internet: what production has that the slot doesn't, or "" when production is open too.</summary>
    public static string SlotContrast(WebEntry slot, Inventory inv)
    {
        if (ProductionOf(slot, inv) is not { } prod) return "";
        var (access, detail) = Evaluate(prod, inv);
        var front = FrontedBy(prod, inv);
        return access switch
        {
            AppAccess.Private => $" Production ({prod.Name}) is private ({detail}), so the slot is a public way into the same app.",
            AppAccess.FrontDoorOnly or AppAccess.Restricted => $" Production ({prod.Name}) is restricted ({detail}), but the slot's rules are its own, so the slot goes around them.",
            AppAccess.Open when front is not null => $" Production sits behind {front}; the slot doesn't.",
            _ => "",
        };
    }

    /// <summary>The Front Door or Application Gateway that sends traffic to this app, if one names its host as an origin.</summary>
    public static string? FrontedBy(WebEntry w, Inventory inv)
    {
        bool Mine(string host) => w.HostNames.Contains(host, StringComparer.OrdinalIgnoreCase);
        if (inv.FrontDoors.FirstOrDefault(f => f.OriginHostNames.Any(Mine)) is { } fd) return $"Front Door {fd.Name}";
        if (inv.ApplicationGateways.FirstOrDefault(a => a.BackendAddresses.Any(Mine)) is { } agw) return $"Application Gateway {agw.Name}";
        return null;
    }

    /// <summary>The WAF in front of a Front Door profile: its policy and mode, or null when there is none.</summary>
    public static WafPolicy? WafOf(FrontDoorProfile fd, Inventory inv) =>
        fd.WafPolicyIds.Select(id => inv.FrontDoorWafPolicies.FirstOrDefault(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase))
                ?? new WafPolicy { Id = id, Name = ResourceIds.NameOf(id) })
            .OrderBy(p => p.Enabled && p.Mode.Equals("Prevention", StringComparison.OrdinalIgnoreCase) ? 0 : 1).FirstOrDefault();

    public static IEnumerable<ExposureEntry> Entries(Inventory inv, Func<string, string> subscriptionName)
    {
        foreach (var w in inv.WebApps)
        {
            var (access, detail) = Evaluate(w, inv);
            if (access == AppAccess.Private) continue;
            var label = AppLabel(w);
            var front = FrontedBy(w, inv);
            var e = new ExposureEntry
            {
                Kind = ExposureKind.WebApp, Entry = w.Name, PublicIp = w.HostNames.FirstOrDefault() ?? "", Target = $"{label} · {subscriptionName(w.SubscriptionId)}",
                Ports = "443, 80", NsgRule = "n/a (access restrictions)", EntryResourceId = w.Id, TargetResourceId = w.Id,
                Evidence = access == AppAccess.NotChecked ? Evidence.Inferred : Evidence.Confirmed,
            };
            switch (access)
            {
                case AppAccess.Open:
                    e.InFront = "None"; e.Unfiltered = true; e.Risk = ExposureRisk.Medium;
                    e.Why = front is not null
                        ? $"{front} sends traffic to this {label.ToLowerInvariant()}, but the app also accepts traffic straight from the internet ({detail}), so anyone can go around it and its WAF. Restrict the app to the Front Door or gateway."
                        : $"The {label.ToLowerInvariant()} is reachable from any internet address ({detail}), with no WAF in front. Only the app's own code and sign-in protect it."
                          + (w.IsSlot ? " A slot runs code that isn't live yet, often with test settings." + SlotContrast(w, inv) : "");
                    break;
                case AppAccess.FrontDoorOnly:
                    bool anyFd = detail.StartsWith("any");
                    e.InFront = "Front Door only"; e.Risk = anyFd ? ExposureRisk.Medium : ExposureRisk.Low;
                    e.Why = anyFd
                        ? "Access is limited to the AzureFrontDoor.Backend service tag with no X-Azure-FDID header check, so any customer's Front Door can reach the app, not only yours."
                        : "Access is limited to your Front Door profile (service tag plus X-Azure-FDID header).";
                    break;
                case AppAccess.Restricted:
                    var src = w.Rules.Where(r => r.Action.Equals("Allow", StringComparison.OrdinalIgnoreCase) && !r.IsVnet).Select(r => r.Source).ToList();
                    e.InFront = $"Access restrictions: {detail}";
                    e.Risk = src.Any(PaasExposure.IsBroad) ? ExposureRisk.Medium : ExposureRisk.Low;
                    e.Why = $"Only these sources reach the app: {string.Join(", ", src.Take(5))}{(src.Count > 5 ? ", …" : "")}.";
                    break;
                default:
                    e.InFront = "Not checked"; e.Risk = ExposureRisk.Medium;
                    e.Why = $"Public network access is on, but the {label.ToLowerInvariant()}'s access restrictions couldn't be read, so it may be open to the internet.";
                    break;
            }
            e.Hops.Add(new("Internet, any source", "HTTPS", "", HopVerdict.Source, Evidence.Inferred));
            e.Hops.Add(new($"{label} {w.Name}", e.InFront == "None" ? "No access restrictions" : e.InFront, e.PublicIp, HopVerdict.Reached, e.Evidence));
            yield return e;
            if (ScmOpen(w, inv) is { } scmDetail)
            {
                var scmHost = w.HostNames.FirstOrDefault(h => h.Contains(".scm.", StringComparison.OrdinalIgnoreCase))
                    ?? (w.HostNames.FirstOrDefault(h => h.EndsWith(".azurewebsites.net", StringComparison.OrdinalIgnoreCase)) is { } d ? d.Insert(d.IndexOf('.'), ".scm") : "");
                var scm = new ExposureEntry
                {
                    Kind = ExposureKind.WebApp, Entry = $"{w.Name} (Kudu/SCM)", PublicIp = scmHost, Target = $"{label} advanced tools · {subscriptionName(w.SubscriptionId)}",
                    Ports = "443", NsgRule = "n/a (access restrictions)", EntryResourceId = w.Id, TargetResourceId = w.Id, Evidence = Evidence.Confirmed,
                    InFront = "None", Unfiltered = true, Risk = ExposureRisk.Medium,
                    Why = $"The main site is restricted, but the advanced tool (Kudu) site has its own rules with {scmDetail}, so any internet address can reach it. Kudu still asks for a sign-in, but deployment and console access sit behind it. Set it to use the main site's rules.",
                };
                scm.Hops.Add(new("Internet, any source", "HTTPS", "", HopVerdict.Source, Evidence.Inferred));
                scm.Hops.Add(new($"Kudu (SCM) site of {w.Name}", "No access restrictions", scmHost, HopVerdict.Reached, Evidence.Confirmed));
                yield return scm;
            }
        }

        foreach (var k in inv.AksClusters)
        {
            if (k.PrivateCluster || k.PublicNetworkAccess.Equals("Disabled", StringComparison.OrdinalIgnoreCase)) continue;
            bool open = k.AuthorizedIpRanges.Count == 0;
            var e = new ExposureEntry
            {
                Kind = ExposureKind.AksApiServer, Entry = k.Name, Target = $"AKS API server · {subscriptionName(k.SubscriptionId)}", Ports = "443",
                InFront = open ? "None" : $"Authorized IP ranges: {k.AuthorizedIpRanges.Count}", PublicIp = open ? "" : string.Join(", ", k.AuthorizedIpRanges.Take(3)),
                NsgRule = "n/a", Unfiltered = open, Evidence = Evidence.Confirmed, EntryResourceId = k.Id, TargetResourceId = k.Id,
                Risk = open ? ExposureRisk.Medium : k.AuthorizedIpRanges.Any(PaasExposure.IsBroad) ? ExposureRisk.Medium : ExposureRisk.Low,
                Why = open
                    ? "The cluster's API server has a public endpoint with no authorized IP ranges, so any internet address can reach it. Only Kubernetes and Entra sign-in protect it. Use a private cluster or set authorized IP ranges."
                    : $"The API server is public but only these ranges reach it: {string.Join(", ", k.AuthorizedIpRanges.Take(5))}.",
            };
            e.Hops.Add(new(open ? "Internet, any source" : $"Internet, from {e.PublicIp}", "TCP 443", "", HopVerdict.Source, Evidence.Inferred));
            e.Hops.Add(new($"AKS API server {k.Name}", e.InFront, "", HopVerdict.Reached, Evidence.Confirmed));
            yield return e;
        }

        foreach (var a in inv.ApiManagement)
        {
            if (a.VirtualNetworkType.Equals("Internal", StringComparison.OrdinalIgnoreCase) || a.PublicNetworkAccess.Equals("Disabled", StringComparison.OrdinalIgnoreCase)) continue;
            var e = new ExposureEntry
            {
                Kind = ExposureKind.ApiManagement, Entry = a.Name, Target = $"API Management gateway · {subscriptionName(a.SubscriptionId)}", Ports = "443",
                PublicIp = string.Join(", ", a.PublicIpAddresses.Take(2)), InFront = "API Management policies", NsgRule = "n/a",
                Evidence = Evidence.Confirmed, Risk = ExposureRisk.Low, EntryResourceId = a.Id, TargetResourceId = a.Id,
                Why = $"The API Management gateway is public ({(a.VirtualNetworkType is { Length: > 0 } t && !t.Equals("None", StringComparison.OrdinalIgnoreCase) ? $"VNet mode {t}" : "no VNet")}). That is its job: what reaches the backends depends on its API policies, which aren't read.",
            };
            e.Hops.Add(new("Internet, any source", "HTTPS", "", HopVerdict.Source, Evidence.Inferred));
            e.Hops.Add(new($"API Management {a.Name}", "Gateway", e.PublicIp, HopVerdict.Forward, Evidence.Confirmed));
            yield return e;
        }

        foreach (var fd in inv.FrontDoors.Where(f => f.DetailRead && f.RoutesRead))
            foreach (var row in EndpointRows(fd, inv)) yield return row;

        foreach (var fd in inv.FrontDoors.Where(f => !(f.DetailRead && f.RoutesRead)))
        {
            var waf = WafOf(fd, inv);
            bool prevention = waf is { Enabled: true } && waf.Mode.Equals("Prevention", StringComparison.OrdinalIgnoreCase);
            var e = new ExposureEntry
            {
                Kind = ExposureKind.FrontDoor, Entry = fd.Name, PublicIp = fd.EndpointHostNames.FirstOrDefault() ?? "",
                Target = fd.OriginHostNames.Count > 0 ? string.Join(", ", fd.OriginHostNames.Take(2)) + (fd.OriginHostNames.Count > 2 ? ", …" : "") : "origins not read",
                Ports = "443, 80", NsgRule = "n/a", EntryResourceId = fd.Id, TargetResourceId = fd.Id,
                Evidence = fd.DetailRead ? Evidence.Confirmed : Evidence.Inferred,
                InFront = waf is null ? "None" : $"WAF policy {waf.Name}{(prevention ? "" : waf.Enabled ? ", detection mode" : ", disabled")}",
                Unfiltered = !fd.DetailRead ? false : waf is null,
            };
            e.Risk = !fd.DetailRead ? ExposureRisk.Medium : prevention ? ExposureRisk.Low : ExposureRisk.Medium;
            e.Why = !fd.DetailRead ? "The Front Door's endpoints and security policies couldn't be read, so whether a WAF protects it is unknown."
                : waf is null ? $"Front Door ({fd.Sku}) forwards internet traffic to its origins with no WAF policy, so nothing inspects requests."
                : !prevention ? $"The WAF policy {waf.Name} is {(waf.Enabled ? "in detection mode: it logs attacks but lets them through" : "disabled")}."
                : $"Internet traffic reaches the origins through Front Door with WAF policy {waf.Name} in prevention mode.";
            e.Hops.Add(new("Internet, any source", "HTTP(S)", "", HopVerdict.Source, Evidence.Inferred));
            e.Hops.Add(new($"Front Door {fd.Name}", e.InFront, e.PublicIp, prevention ? HopVerdict.Inspect : HopVerdict.Forward, e.Evidence));
            e.Hops.Add(new(e.Target, "Origins", "", HopVerdict.Reached, e.Evidence));
            yield return e;
        }
    }

    /// <summary>Findings only for entry points with nothing in front of them, or that can be gone around.</summary>
    public static IEnumerable<Finding> Findings(Inventory inv)
    {
        foreach (var w in inv.WebApps)
        {
            var (access, detail) = Evaluate(w, inv);
            var label = AppLabel(w);
            var front = FrontedBy(w, inv);
            if (access == AppAccess.Open && front is not null)
                yield return new Finding
                {
                    Code = "ORIGIN-BYPASS", Severity = Severity.Medium, ResourceId = w.Id,
                    Title = $"{label} {w.Name} can be reached around {front}",
                    Detail = $"{front} names this app as an origin, but the app has {detail}, so traffic can skip it and its WAF. Restrict the app to the AzureFrontDoor.Backend tag with your X-Azure-FDID header, or to the gateway's subnet, or use a private endpoint.",
                };
            else if (access == AppAccess.Open && w.IsSlot)
                yield return new Finding
                {
                    Code = "WEBAPP-SLOT-OPEN", Severity = Severity.Medium, ResourceId = w.Id,
                    Title = $"Deployment slot {w.Name} is open to the internet",
                    Detail = $"The slot has {detail} and nothing in front of it, so anyone can reach {(w.HostNames.FirstOrDefault() is { } h ? h : "its host name")}. Slots have their own access restrictions and private endpoints: they don't follow production's."
                        + SlotContrast(w, inv) + " Restrict the slot to your deployment and test networks, or turn its public access off.",
                };
            else if (access == AppAccess.Open)
                yield return new Finding
                {
                    Code = "WEBAPP-PUBLIC-DIRECT", Severity = Severity.Medium, ResourceId = w.Id,
                    Title = $"{label} {w.Name} is open to the internet with nothing in front",
                    Detail = $"It has {detail} and no Front Door or Application Gateway sends traffic to it, so no WAF sees its requests. Put it behind a WAF and restrict access, or turn public access off if it's internal.",
                };
            if (ScmOpen(w, inv) is { } scmDetail)
                yield return new Finding
                {
                    Code = "WEBAPP-SCM-OPEN", Severity = Severity.Medium, ResourceId = w.Id,
                    Title = $"{label} {w.Name}'s Kudu (SCM) site is open while the app is restricted",
                    Detail = $"The advanced tool site has its own access restrictions with {scmDetail}. Turn on \"Use main site rules\" for it, or restrict it to your admin networks.",
                };
            if (access == AppAccess.FrontDoorOnly && detail.StartsWith("any"))
                yield return new Finding
                {
                    Code = "WEBAPP-ANY-FRONTDOOR", Severity = Severity.Low, ResourceId = w.Id,
                    Title = $"{label} {w.Name} accepts any customer's Front Door",
                    Detail = "Its access restriction allows the AzureFrontDoor.Backend service tag without an X-Azure-FDID header check, so other Azure customers' Front Door profiles can reach it too. Add the header filter with your profile's id.",
                };
        }
        foreach (var k in inv.AksClusters.Where(k => !k.PrivateCluster && !k.PublicNetworkAccess.Equals("Disabled", StringComparison.OrdinalIgnoreCase) && k.AuthorizedIpRanges.Count == 0))
            yield return new Finding
            {
                Code = "AKS-API-PUBLIC", Severity = Severity.Medium, ResourceId = k.Id,
                Title = $"AKS cluster {k.Name}'s API server is open to the internet",
                Detail = "The API server has a public endpoint and no authorized IP ranges. Make it a private cluster, or set authorized IP ranges to your admin networks.",
            };
        foreach (var fd in inv.FrontDoors.Where(f => f.DetailRead && f.RoutesRead))
            foreach (var f in EndpointFindings(fd, inv)) yield return f;
        foreach (var fd in inv.FrontDoors.Where(f => f.DetailRead && !f.RoutesRead))
        {
            var waf = WafOf(fd, inv);
            if (waf is null)
                yield return new Finding
                {
                    Code = "FRONTDOOR-NO-WAF", Severity = Severity.Medium, ResourceId = fd.Id,
                    Title = $"Front Door {fd.Name} has no WAF policy",
                    Detail = "It forwards internet traffic to its origins and no security policy attaches a WAF. Attach a WAF policy in prevention mode (Premium for managed rule sets).",
                };
            else if (!waf.Enabled || !waf.Mode.Equals("Prevention", StringComparison.OrdinalIgnoreCase))
                yield return new Finding
                {
                    Code = "FRONTDOOR-WAF-DETECTION", Severity = Severity.Low, ResourceId = fd.Id,
                    Title = $"Front Door {fd.Name} WAF only detects",
                    Detail = $"WAF policy {waf.Name} is {(waf.Enabled ? "in detection mode" : "disabled")}, so it doesn't block attacks.",
                };
        }
    }

    /// <summary>How a WAF policy treats one domain of a route.</summary>
    public enum DomainWaf { Prevention, PartialPaths, Detection, Disabled, ModeUnknown, None }

    /// <summary>One domain an endpoint answers on, through one route, with the WAF that applies to it.</summary>
    public sealed record ServedDomain(string Domain, string Route, DomainWaf State, WafPolicy? Policy, string Scope, List<string> OnlyPaths, List<string> Origins);

    /// <summary>What an endpoint serves: every domain of every enabled route (none when the endpoint is disabled).</summary>
    public static List<ServedDomain> Served(FrontDoorEndpoint ep, Inventory inv)
    {
        if (!ep.Enabled) return [];
        var list = new List<ServedDomain>();
        foreach (var r in ep.Routes.Where(r => r.Enabled))
            foreach (var d in r.Domains)
            {
                WafPolicy? policy = d.WafPolicyId is { } id
                    ? inv.FrontDoorWafPolicies.FirstOrDefault(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) ?? new WafPolicy { Id = id, Name = ResourceIds.NameOf(id) }
                    : null;
                var state = policy is null ? DomainWaf.None
                    : !inv.FrontDoorWafPolicies.Any(p => p.Id.Equals(policy.Id, StringComparison.OrdinalIgnoreCase)) ? DomainWaf.ModeUnknown
                    : !policy.Enabled ? DomainWaf.Disabled
                    : !policy.Mode.Equals("Prevention", StringComparison.OrdinalIgnoreCase) ? DomainWaf.Detection
                    : d.OnlyPaths.Count > 0 ? DomainWaf.PartialPaths : DomainWaf.Prevention;
                list.Add(new(d.Domain, r.Name, state, policy, d.Scope, d.OnlyPaths, r.OriginHostNames));
            }
        return list;
    }

    private static string Describe(ServedDomain d) => d.State switch
    {
        DomainWaf.None => d.Domain,
        DomainWaf.PartialPaths => $"{d.Domain} (WAF {d.Policy!.Name} only on {string.Join(", ", d.OnlyPaths)})",
        DomainWaf.Detection => $"{d.Domain} (WAF {d.Policy!.Name} in detection mode)",
        DomainWaf.Disabled => $"{d.Domain} (WAF {d.Policy!.Name} disabled)",
        _ => $"{d.Domain} (WAF {d.Policy!.Name})",
    };

    private static string List(IEnumerable<string> items, int max = 4)
    {
        var all = items.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return string.Join(", ", all.Take(max)) + (all.Count > max ? $" and {all.Count - max} more" : "");
    }

    /// <summary>One exposure row per Front Door endpoint that serves traffic, with the WAF of each domain its routes answer on.</summary>
    public static IEnumerable<ExposureEntry> EndpointRows(FrontDoorProfile fd, Inventory inv)
    {
        foreach (var ep in fd.Endpoints)
        {
            var served = Served(ep, inv);
            if (served.Count == 0) continue;
            var none = served.Where(d => d.State is DomainWaf.None or DomainWaf.PartialPaths).ToList();
            var weak = served.Where(d => d.State is DomainWaf.Detection or DomainWaf.Disabled).ToList();
            bool allPrevention = served.All(d => d.State == DomainWaf.Prevention);
            var domains = served.Select(d => d.Domain).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var policies = served.Where(d => d.Policy is not null).Select(d => d.Policy!.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var origins = served.SelectMany(d => d.Origins).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var e = new ExposureEntry
            {
                Kind = ExposureKind.FrontDoor, Entry = $"{fd.Name} / {ep.Name}", PublicIp = List(domains, 2),
                Target = origins.Count > 0 ? List(origins, 2) : "origins not read",
                Ports = "443, 80", NsgRule = "n/a", EntryResourceId = fd.Id, TargetResourceId = fd.Id, Evidence = Evidence.Confirmed,
                InFront = none.Count == served.Count ? "None"
                    : none.Count > 0 ? $"WAF on {served.Count - none.Count} of {served.Count} domain routes"
                    : $"WAF {(policies.Count == 1 ? "policy" : "policies")} {List(policies, 2)}{(weak.Count > 0 ? ", detection mode or disabled on some" : allPrevention ? "" : ", mode not read")}",
                Unfiltered = none.Count == served.Count,
                Risk = allPrevention ? ExposureRisk.Low : ExposureRisk.Medium,
            };
            e.Why = none.Count == served.Count
                ? $"Endpoint {ep.Name} of Front Door {fd.Name} forwards internet traffic for {List(domains)} with no WAF policy, so nothing inspects requests."
                : none.Count > 0
                ? $"Endpoint {ep.Name} has a WAF on some domains, but not on {List(none.Select(Describe))}: requests there reach the origins uninspected."
                : weak.Count > 0
                ? $"The WAF doesn't block on {List(weak.Select(Describe))}: it logs attacks but lets them through."
                : allPrevention
                ? $"Every domain of endpoint {ep.Name} ({List(domains)}) is covered by WAF policy {List(policies, 2)} in prevention mode."
                : $"Endpoint {ep.Name} has WAF policy {List(policies, 2)}, but its mode couldn't be read (the policy is outside the scan).";
            if (ep.Routes.Count(r => !r.Enabled) is var off and > 0)
                e.Why += $" {off} disabled route{(off == 1 ? " isn't" : "s aren't")} counted: {List(ep.Routes.Where(r => !r.Enabled).Select(r => r.Name))}.";
            e.Hops.Add(new("Internet, any source", "HTTP(S)", "", HopVerdict.Source, Evidence.Inferred));
            e.Hops.Add(new($"Front Door {fd.Name}, endpoint {ep.Name}", e.InFront, e.PublicIp, allPrevention ? HopVerdict.Inspect : HopVerdict.Forward, Evidence.Confirmed));
            e.Hops.Add(new(e.Target, "Origins", "", HopVerdict.Reached, Evidence.Confirmed));
            yield return e;
        }
    }

    /// <summary>Per endpoint: domains a route serves with no WAF (or a WAF on only some paths), else domains whose WAF only detects.</summary>
    public static IEnumerable<Finding> EndpointFindings(FrontDoorProfile fd, Inventory inv)
    {
        foreach (var ep in fd.Endpoints)
        {
            var served = Served(ep, inv);
            if (served.Count == 0) continue;
            var none = served.Where(d => d.State is DomainWaf.None or DomainWaf.PartialPaths).ToList();
            var weak = served.Where(d => d.State is DomainWaf.Detection or DomainWaf.Disabled).ToList();
            var routes = List(none.Select(d => d.Route));
            if (none.Count > 0)
                yield return new Finding
                {
                    Code = "FRONTDOOR-NO-WAF", Severity = Severity.Medium, ResourceId = fd.Id,
                    Title = none.Count == served.Count
                        ? $"Front Door {fd.Name} endpoint {ep.Name} has no WAF policy"
                        : $"Front Door {fd.Name} endpoint {ep.Name} has no WAF on {List(none.Select(d => d.Domain), 2)}",
                    Detail = $"Route{(none.Select(d => d.Route).Distinct().Count() == 1 ? "" : "s")} {routes} forward{(none.Select(d => d.Route).Distinct().Count() == 1 ? "s" : "")} internet traffic for {List(none.Select(Describe))} to "
                        + (none.SelectMany(d => d.Origins).Any() ? List(none.SelectMany(d => d.Origins), 3) : "the origins")
                        + " and no security policy covers "
                        + (none.Count == 1 ? "it" : "them") + ". Attach a WAF policy in prevention mode to these domains or routes (Premium for managed rule sets).",
                };
            else if (weak.Count > 0)
                yield return new Finding
                {
                    Code = "FRONTDOOR-WAF-DETECTION", Severity = Severity.Low, ResourceId = fd.Id,
                    Title = $"Front Door {fd.Name} endpoint {ep.Name} WAF only detects",
                    Detail = $"On {List(weak.Select(Describe))} the WAF logs attacks but doesn't block them. Switch the policy to prevention mode.",
                };
        }
    }
}
