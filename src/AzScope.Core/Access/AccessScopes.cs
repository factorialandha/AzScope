namespace AzScope.Core.Access;

/// <summary>One scope in the resource access tree: a subscription, resource group, resource or child resource.</summary>
public sealed class ScopeNode
{
    public string Scope { get; init; } = "";
    public string Name { get; init; } = "";
    public ScopeLevel Level { get; init; }
    /// <summary>The resource type (Microsoft.Storage/storageAccounts), "Resource group" or "Subscription".</summary>
    public string Type { get; init; } = "";
    public List<ScopeNode> Children { get; } = [];
    /// <summary>Role assignments made at exactly this scope (active and PIM-eligible).</summary>
    public int Direct { get; set; }
    /// <summary>Direct assignments here or anywhere below.</summary>
    public int DirectBelow { get; set; }
    public ScopeNode? Parent { get; set; }
}

/// <summary>How a principal has a role at a scope: assigned there, or inherited from a scope above it.</summary>
public sealed record EffectiveAccess(AccessAssignment Assignment, bool Direct, string From, ScopeLevel FromLevel);

/// <summary>
/// Effective Azure RBAC per scope, from the assignments already read: what applies at a resource is everything
/// assigned at it and at every scope above it (resource group, subscription, management groups, root). Deny
/// assignments and role conditions aren't evaluated; a condition is shown on the assignment.
/// </summary>
public sealed class AccessScopes
{
    private readonly AccessReport _r;
    private readonly Dictionary<string, List<AccessAssignment>> _byScope = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<AccessAssignment> _above = [];   // root and management groups
    private readonly Dictionary<string, ScopeNode> _nodes = new(StringComparer.OrdinalIgnoreCase);

    public List<ScopeNode> Roots { get; } = [];
    public int ScopeCount => _nodes.Count;

    public static string Key(string scope) => scope.Trim().TrimEnd('/');

    public AccessScopes(AccessReport r)
    {
        _r = r;
        foreach (var a in r.Assignments)
        {
            if (a.Level is ScopeLevel.Root or ScopeLevel.ManagementGroup) { _above.Add(a); continue; }
            var k = Key(a.Scope);
            if (!_byScope.TryGetValue(k, out var list)) _byScope[k] = list = [];
            list.Add(a);
        }
        Build();
    }

    /// <summary>
    /// The scopes above this one that can carry assignments, nearest last: the subscription (2 segments), the resource
    /// group (4), then the resource and each parent resource (8, 10, …). For a resource made directly on the subscription
    /// (/subscriptions/X/providers/NS/…) the 4-segment prefix is "/subscriptions/X/providers/NS", which is no scope; nothing
    /// is keyed there, so it is skipped harmlessly.
    /// </summary>
    public static IEnumerable<string> Ancestors(string scope)
    {
        var s = Key(scope);
        var segments = 0;
        for (var i = s.IndexOf('/', 1); i > 0; i = s.IndexOf('/', i + 1))
        {
            segments++;
            if (segments is 2 or 4 || segments >= 8 && segments % 2 == 0) yield return s[..i];
        }
    }

    private void Build()
    {
        ScopeNode Add(string scope, string name, ScopeLevel level, string type)
        {
            var k = Key(scope);
            if (_nodes.TryGetValue(k, out var n)) return n;
            n = new ScopeNode { Scope = k, Name = name, Level = level, Type = type };
            _nodes[k] = n;
            return n;
        }
        foreach (var s in _r.Subscriptions) Add($"/subscriptions/{s.Id}", s.Name.Length > 0 ? s.Name : s.Id, ScopeLevel.Subscription, "Subscription");
        foreach (var x in _r.Resources)
        {
            var rg = x.Type.Equals("Microsoft.Resources/resourceGroups", StringComparison.OrdinalIgnoreCase);
            Add(x.Id, x.Name.Length > 0 ? x.Name : x.Id.Split('/')[^1], rg ? ScopeLevel.ResourceGroup : ScopeLevel.Resource, rg ? "Resource group" : x.Type);
        }
        // Scopes that hold assignments but weren't listed: child resources (a blob container, a key vault secret's
        // vault), or resources in a subscription whose list was refused.
        foreach (var k in _byScope.Keys) Add(k, NameOf(k), AccessIds.LevelOf(k), TypeOf(k));

        // Each node hangs under its nearest listed ancestor; a gap (an unlisted resource group) is filled in.
        foreach (var n in _nodes.Values.OrderBy(n => n.Scope.Length).ToList())
        {
            if (n.Level == ScopeLevel.Subscription) { Roots.Add(n); continue; }
            ScopeNode? parent = null;
            foreach (var a in Ancestors(n.Scope).Reverse())
            {
                if (_nodes.TryGetValue(a, out parent)) break;
                var lvl = AccessIds.LevelOf(a);
                if (lvl is ScopeLevel.Subscription or ScopeLevel.ResourceGroup) { parent = Add(a, NameOf(a), lvl, lvl == ScopeLevel.Subscription ? "Subscription" : "Resource group"); break; }
            }
            if (parent is null) { Roots.Add(n); continue; }
            if (parent.Parent is null && !Roots.Contains(parent))
            {
                if (parent.Level == ScopeLevel.Subscription) Roots.Add(parent);
                else Hang(parent);
            }
            n.Parent = parent;
            parent.Children.Add(n);
        }

        foreach (var n in _nodes.Values) n.Direct = _byScope.TryGetValue(n.Scope, out var l) ? l.Count : 0;
        foreach (var root in Roots) Sum(root);
        Sort(Roots);
    }

    // A filled-in resource group (or subscription) gets its own parent the same way.
    private void Hang(ScopeNode n)
    {
        foreach (var a in Ancestors(n.Scope).Reverse())
            if (_nodes.TryGetValue(a, out var p)) { n.Parent = p; p.Children.Add(n); return; }
        Roots.Add(n);
    }

    private static int Sum(ScopeNode n)
    {
        var total = n.Direct;
        foreach (var c in n.Children) total += Sum(c);
        return n.DirectBelow = total;
    }

    private static void Sort(List<ScopeNode> list)
    {
        list.Sort((a, b) => a.Level != b.Level ? a.Level.CompareTo(b.Level)
            : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase) is var c && c != 0 ? c
            : string.Compare(a.Scope, b.Scope, StringComparison.OrdinalIgnoreCase));
        foreach (var n in list) Sort(n.Children);
    }

    public ScopeNode? Node(string scope) => _nodes.GetValueOrDefault(Key(scope));

    public IEnumerable<ScopeNode> All => _nodes.Values;

    /// <summary>Everything that applies at a scope: assigned there (direct), or at a scope above it (inherited, nearest first).</summary>
    public List<EffectiveAccess> Effective(string scope)
    {
        var s = Key(scope);
        var sub = s.Split('/', StringSplitOptions.RemoveEmptyEntries) is [var first, var id, ..] && first.Equals("subscriptions", StringComparison.OrdinalIgnoreCase) ? id : null;
        var list = new List<EffectiveAccess>();
        if (_byScope.TryGetValue(s, out var here)) list.AddRange(here.Select(a => new EffectiveAccess(a, true, "This scope", AccessIds.LevelOf(s))));
        foreach (var a in Ancestors(s).Reverse())
            if (_byScope.TryGetValue(a, out var above))
                list.AddRange(above.Select(x => new EffectiveAccess(x, false, $"{AccessIds.LevelText(AccessIds.LevelOf(a))} {_nodes.GetValueOrDefault(a)?.Name ?? NameOf(a)}", AccessIds.LevelOf(a))));
        if (sub is not null)
            list.AddRange(_above.Where(a => a.SubscriptionIds.Contains(sub, StringComparer.OrdinalIgnoreCase))
                .OrderBy(a => a.Level == ScopeLevel.Root ? 1 : 0)
                .Select(a => new EffectiveAccess(a, false, a.Level == ScopeLevel.Root ? "Tenant root" : $"Management group {AccessIds.ScopeName(a.Scope, _r)}", a.Level)));
        return list;
    }

    /// <summary>
    /// Deny assignments that apply at a scope: made there, or above it unless they stop at their own scope. They block
    /// the listed actions whatever role assignments say, so access shown at the scope can be overstated without them.
    /// </summary>
    public List<DenyAssignment> Denies(string scope)
    {
        var s = Key(scope);
        var sub = s.Split('/', StringSplitOptions.RemoveEmptyEntries) is [var first, var id, ..] && first.Equals("subscriptions", StringComparison.OrdinalIgnoreCase) ? id : null;
        return _r.DenyAssignments.Where(d =>
        {
            var at = Key(d.Scope);
            if (at.Equals(s, StringComparison.OrdinalIgnoreCase)) return true;
            if (d.DoNotApplyToChildScopes) return false;
            // Set at a management group or the tenant root: it applies to the subscriptions whose list returned it.
            if (!at.StartsWith("/subscriptions/", StringComparison.OrdinalIgnoreCase))
                return sub is not null && d.SubscriptionIds.Contains(sub, StringComparer.OrdinalIgnoreCase);
            return s.StartsWith(at + "/", StringComparison.OrdinalIgnoreCase);
        }).ToList();
    }

    /// <summary>One line for the scope's summary: "1 deny assignment also applies here, so some of this access is blocked: …".</summary>
    public static string DenyText(IReadOnlyList<DenyAssignment> denies, bool hasAccess = true) => denies.Count == 0 ? ""
        : (hasAccess
            ? $" {denies.Count} deny assignment{(denies.Count == 1 ? " also applies" : "s also apply")} here, so some of this access is blocked: "
            : $" {(denies.Count == 1 ? "A deny assignment applies" : $"{denies.Count} deny assignments apply")} here: ") +
          string.Join("; ", denies.Select(d => $"{(d.Name.Length > 0 ? d.Name : NameOf(d.Id))}: {d.Summary}")) + ".";

    /// <summary>
    /// Scopes whose name, type or id contains the text, at most <paramref name="max"/> of them, and whether there were more.
    /// For the scope tree's find box: the tree then shows these and the scopes above them.
    /// </summary>
    public (List<ScopeNode> Matches, bool More) Find(string text, int max = 500)
    {
        var q = text.Trim();
        var matches = new List<ScopeNode>();
        if (q.Length == 0) return (matches, false);
        foreach (var n in _nodes.Values)
        {
            if (!n.Name.Contains(q, StringComparison.OrdinalIgnoreCase) && !n.Type.Contains(q, StringComparison.OrdinalIgnoreCase)
                && !n.Scope.Contains(q, StringComparison.OrdinalIgnoreCase)) continue;
            if (matches.Count == max) return (matches, true);
            matches.Add(n);
        }
        return (matches, false);
    }

    /// <summary>The effective access at one scope as CSV: each assignment that applies there, direct or inherited.</summary>
    public string Csv(string scope)
    {
        var rows = AccessRows.Build(_r).ToDictionary(x => x.Assignment.Id, StringComparer.OrdinalIgnoreCase);
        var node = Node(scope);
        return Export.Csv.Table(["Scope", "Scope type", "Risk", "Principal", "Principal type", "Principal id", "Role", "Role type", "Direct or inherited", "Assigned at", "State", "Condition", "Why flagged", "Assignment id"],
            Effective(scope).Select(e =>
            {
                var x = rows.GetValueOrDefault(e.Assignment.Id);
                return new[]
                {
                    Key(scope), node?.Type ?? TypeOf(scope), x?.RiskText ?? "", x?.Principal ?? e.Assignment.PrincipalId, x?.PrincipalKind ?? e.Assignment.PrincipalType,
                    e.Assignment.PrincipalId, e.Assignment.RoleName, x?.RoleKind ?? "", e.Direct ? "Direct" : $"Inherited from {e.From}", e.Assignment.Scope,
                    x?.State ?? AccessRows.StateText(e.Assignment), e.Assignment.Condition ?? "", x?.Why ?? "", e.Assignment.Id,
                };
            }));
    }

    /// <summary>The last segment of a scope, as its name.</summary>
    public static string NameOf(string scope) => Key(scope).Split('/')[^1];

    /// <summary>The resource type from a resource id: providers/{ns}/{type}/{name}[/{child}/{name}…].</summary>
    public static string TypeOf(string scope)
    {
        var parts = Key(scope).Split('/', StringSplitOptions.RemoveEmptyEntries);
        var p = Array.FindLastIndex(parts, x => x.Equals("providers", StringComparison.OrdinalIgnoreCase));
        if (p < 0 || p + 2 >= parts.Length) return AccessIds.LevelText(AccessIds.LevelOf(scope));
        var types = new List<string> { parts[p + 1] };
        for (var i = p + 2; i < parts.Length; i += 2) types.Add(parts[i]);
        return string.Join("/", types);
    }
}
