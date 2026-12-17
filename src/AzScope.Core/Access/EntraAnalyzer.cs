using AzScope.Core.Model;

namespace AzScope.Core.Access;

/// <summary>
/// Findings for Entra ID roles, PIM role settings and Conditional Access. Each one is something to review: the tool
/// only reports and never changes a role, a setting or a policy.
/// </summary>
public enum CaGapStatus { Covered, ReportOnly, Missing }

/// <summary>One baseline Conditional Access scenario: whether enabled policies cover it, and which.</summary>
public sealed record CaGap(string Key, string Scenario, CaGapStatus Status, List<string> Policies, string? Code, Severity Severity, string Why, bool Inferred)
{
    public string StatusText => Status switch { CaGapStatus.Covered => "Covered", CaGapStatus.ReportOnly => "Report-only", _ => "Gap" };
    public string PoliciesText => Policies.Count == 0 ? "None" : string.Join(", ", Policies);
}

public static class EntraAnalyzer
{
    public const int MaxGlobalAdmins = 5;
    public static readonly TimeSpan LongActivation = TimeSpan.FromHours(8);

    public static string Label(AccessReport r, EntraAssignment a) => AccessAnalyzer.Label(r.Principal(a.PrincipalId), a.PrincipalHint, a.PrincipalId);

    public static PrincipalKind KindOf(AccessReport r, EntraAssignment a) =>
        r.Principal(a.PrincipalId)?.Kind is { } k && k != PrincipalKind.Unknown ? k : AccessDiscovery.KindOf(a.PrincipalType);

    public static string KindLabel(AccessReport r, EntraAssignment a) =>
        AccessAnalyzer.KindLabel(new AccessAssignment { PrincipalType = a.PrincipalType }, r.Principal(a.PrincipalId));

    public static string StateText(EntraAssignment a) => a.State == AssignmentState.Eligible ? "Eligible" : a.PimActivated ? "Activated" : "Active";

    /// <summary>Enabled policies that require MFA for every sign-in to every app, for all users or for the given role.</summary>
    public static List<CaPolicy> MfaPolicies(EntraReport e, string? role = null) =>
        e.Policies.Where(p => p.Enabled && p.RequiresMfa && p.AllApps && p.Unconditional
                              && (p.AllUsers || (role is not null && p.IncludeRoles.Contains(role, StringComparer.OrdinalIgnoreCase)))).ToList();

    public static List<Finding> Analyze(AccessReport r)
    {
        var list = new List<Finding>();
        if (r.Entra is not { } e) return list;

        void Add(string code, Severity sev, string id, string title, string detail, bool inferred = false) =>
            list.Add(new Finding { Code = code, Severity = sev, Title = title, Detail = detail, ResourceId = id, Inferred = inferred });

        var mfaAll = MfaPolicies(e);
        var mfaAdmins = MfaPolicies(e, EntraRoles.GlobalAdministrator);
        var excludedFromMfa = new HashSet<string>(mfaAdmins.SelectMany(p => p.ExcludeUsers.Concat(p.ExcludeGroups)), StringComparer.OrdinalIgnoreCase);

        // 1. Role holders.
        if (e.RolesRead)
        {
            foreach (var a in e.Assignments)
            {
                var p = r.Principal(a.PrincipalId);
                var who = Label(r, a);
                var privileged = e.IsPrivileged(a.RoleDefinitionId);
                var takeover = EntraRoles.TenantTakeover.Contains(e.Role(a.RoleDefinitionId)?.TemplateId ?? a.RoleDefinitionId);
                var how = a.State == AssignmentState.Eligible ? "is eligible for" : a.PimActivated ? "has activated" : "holds";
                var kind = KindOf(r, a);
                var where = a.DirectoryScopeId is "/" or "" ? "" : $" ({a.ScopeText})";

                if (p is { Found: false })
                {
                    Add("ENTRA-ORPHANED", Severity.Low, a.Id, $"{a.RoleName} assigned to a deleted principal",
                        $"{a.RoleName}{where} is assigned to {a.PrincipalId}, which no longer exists in the directory. Remove it in Entra ID (AzScope only reports).");
                    continue;
                }
                if (p is { Enabled: false })
                    Add("ENTRA-DISABLED", privileged ? Severity.Medium : Severity.Low, a.Id, $"Disabled account still {(a.State == AssignmentState.Eligible ? "eligible for" : "holds")} {a.RoleName}",
                        $"{who} is disabled but {how} {a.RoleName}{where}. Re-enabling the account would restore the role at once.");
                if (!privileged) continue;

                if (p is { Guest: true })
                    Add("ENTRA-GUEST-PRIV", Severity.High, a.Id, $"Guest with {a.RoleName}",
                        $"{who} is a guest (B2B) account and {how} {a.RoleName}{where}. Their sign-in and leavers process belong to another directory. Review whether it's still needed.");

                if (kind == PrincipalKind.Group && AccessAnalyzer.ActiveMembers(r, a.PrincipalId) is { Count: > 0 } members)
                {
                    if (members.Where(m => m.Guest).ToList() is { Count: > 0 } guests)
                        Add("ENTRA-GROUP-GUEST", Severity.High, a.Id, $"Guest in a group with {a.RoleName}", AccessAnalyzer.GuestsInGroup(who, how, a.RoleName, where, guests));
                    if (members.Where(m => m.Kind is PrincipalKind.ServicePrincipal or PrincipalKind.ManagedIdentity).ToList() is { Count: > 0 } apps)
                        Add("ENTRA-GROUP-SP", takeover ? Severity.High : Severity.Medium, a.Id, $"App in a group with {a.RoleName}",
                            $"{who} {how} {a.RoleName}{where}, and {AccessAnalyzer.Names(apps)} {(apps.Count == 1 ? "is a service principal" : "are service principals")} in it, so " +
                            $"{(apps.Count == 1 ? "it gets" : "they get")} the role too. Whoever controls {(apps.Count == 1 ? "its" : "their")} credentials can use the role without MFA or Conditional Access for users.");
                }

                if (kind is PrincipalKind.ServicePrincipal or PrincipalKind.ManagedIdentity)
                {
                    Add("ENTRA-SP-PRIV", takeover ? Severity.High : Severity.Medium, a.Id, $"{(kind == PrincipalKind.ManagedIdentity ? "Managed identity" : "Service principal")} with {a.RoleName}",
                        $"{who} {how} {a.RoleName}{where}. Whoever controls its credentials can use the role without MFA or Conditional Access for users. " +
                        "Prefer an application permission scoped to what it does, and review who owns the app.");
                }
                else if (a.State == AssignmentState.Active && !a.PimActivated)
                {
                    var breakGlass = excludedFromMfa.Contains(a.PrincipalId);
                    Add("ENTRA-STANDING-PRIV", Severity.Medium, a.Id, $"Standing {a.RoleName}",
                        $"{who} holds {a.RoleName}{where} permanently. " +
                        (breakGlass
                            ? "It is excluded from the MFA Conditional Access policy, so it looks like an emergency (break-glass) account: keep it, but monitor its sign-ins and keep its credentials offline."
                            : e.PimRead ? "Make it PIM-eligible so it is activated only when needed, with MFA and a time limit." : "With Entra ID P2, PIM can make it eligible so it is activated only when needed.") +
                        (kind == PrincipalKind.Group ? r.MembersRead(a.PrincipalId) && r.MembersOf(a.PrincipalId) is var gm
                            ? $" It is assigned to a group: everyone in the group holds it ({gm.Count} {(gm.Count == 1 ? "member" : "members")}{(gm.Count > 0 ? $": {AccessAnalyzer.Names(gm)}" : "")})."
                            : " It is assigned to a group: everyone in the group holds it." : ""),
                        inferred: breakGlass);
                }
            }

            // 2. How many Global Administrators (Microsoft: fewer than five, and at least two for emergencies).
            var globals = e.Assignments.Where(a => (e.Role(a.RoleDefinitionId)?.TemplateId ?? a.RoleDefinitionId).Equals(EntraRoles.GlobalAdministrator, StringComparison.OrdinalIgnoreCase)
                                                   && r.Principal(a.PrincipalId) is not { Found: false })
                .SelectMany(a => AccessAnalyzer.Holders(r, a.PrincipalId)).Distinct().Count();
            if (globals > MaxGlobalAdmins)
                Add("ENTRA-GA-COUNT", Severity.Medium, $"entra-role/{EntraRoles.GlobalAdministrator}", $"{globals} Global Administrators",
                    $"{globals} principals hold or are eligible for Global Administrator (people inside groups that hold it are counted). Microsoft recommends fewer than {MaxGlobalAdmins}. " +
                    "Most admin work needs a narrower role (User, Groups, Exchange or Security Administrator, for example).");
            else if (globals == 1)
                Add("ENTRA-GA-ONE", Severity.Low, $"entra-role/{EntraRoles.GlobalAdministrator}", "Only one Global Administrator",
                    "Only one principal holds Global Administrator. If it is lost, nobody can manage the tenant. Microsoft recommends two emergency (break-glass) accounts.");
        }

        // 3. PIM settings for privileged roles that PIM is used for.
        if (e.RoleSettingsRead && e.Assignments.Any(a => a.State == AssignmentState.Eligible))
        {
            foreach (var s in e.RoleSettings)
            {
                var template = e.Role(s.RoleDefinitionId)?.TemplateId ?? s.RoleDefinitionId;
                var eligible = e.Assignments.Any(a => a.State == AssignmentState.Eligible && a.RoleDefinitionId.Equals(s.RoleDefinitionId, StringComparison.OrdinalIgnoreCase));
                var takeover = EntraRoles.TenantTakeover.Contains(template);
                if (!e.IsPrivileged(s.RoleDefinitionId) || !(eligible || template.Equals(EntraRoles.GlobalAdministrator, StringComparison.OrdinalIgnoreCase))) continue;
                var id = $"entra-role-setting/{s.RoleDefinitionId}";
                if (!s.RequiresMfa && !s.RequiresAuthContext)
                {
                    var covered = mfaAdmins.Count > 0 || e.SecurityDefaults == true;
                    Add("PIM-NO-MFA", takeover && !covered ? Severity.High : Severity.Medium, id, $"{s.RoleName} activates without MFA",
                        $"Activating {s.RoleName} in PIM doesn't ask for MFA or an authentication context. " +
                        (covered ? "Conditional Access asks for MFA at sign-in, but a stolen session can still activate the role. " : "") +
                        "Turn on \"Require Azure MFA on activation\" in the role's PIM settings.");
                }
                if (takeover && !s.RequiresApproval)
                    Add("PIM-NO-APPROVAL", Severity.Medium, id, $"{s.RoleName} activates without approval",
                        $"Anyone eligible for {s.RoleName} can activate it on their own. This role can take over the tenant; require approval from a second admin.");
                if (s.MaxActivation is { } max && max > LongActivation)
                    Add("PIM-LONG-ACTIVATION", Severity.Low, id, $"{s.RoleName} stays active for {Hours(max)}",
                        $"An activation of {s.RoleName} lasts up to {Hours(max)}. Microsoft's default is 8 hours; shorter keeps standing access low.");
                if (s.PermanentActiveAllowed)
                    Add("PIM-PERMANENT-ACTIVE", Severity.Low, id, $"{s.RoleName} allows permanent active assignments",
                        $"Admins can assign {s.RoleName} as active with no end date, which bypasses PIM. Require active assignments to expire.");
            }
        }

        // 4. Conditional Access.
        if (e.ConditionalAccessRead && e.SecurityDefaults != true)
        {
            if (mfaAdmins.Count == 0)
                Add("CA-NO-MFA-ADMINS", Severity.High, "conditional-access/admins", "No Conditional Access policy requires MFA for admins",
                    "No enabled policy requires MFA (or an authentication strength) for Global Administrators on every app. " +
                    "Admin accounts are the first target of phishing and password spray. Microsoft's template: \"Require multifactor authentication for admins\".");
            if (mfaAll.Count == 0)
                Add("CA-NO-MFA-ALL", Severity.Medium, "conditional-access/all-users", "No Conditional Access policy requires MFA for all users",
                    "No enabled policy requires MFA for all users on every app without conditions. Policies limited by location, platform or risk leave other sign-ins with a password only.");
            if (!e.Policies.Any(p => p.Enabled && p.Blocks && (p.AllUsers || p.IncludeRoles.Count > 0)
                                     && p.ClientAppTypes.Contains("exchangeActiveSync", StringComparer.OrdinalIgnoreCase) && p.ClientAppTypes.Contains("other", StringComparer.OrdinalIgnoreCase)))
                Add("CA-LEGACY-AUTH", Severity.Medium, "conditional-access/legacy", "Legacy authentication isn't blocked",
                    "No enabled policy blocks Exchange ActiveSync and other legacy clients. Legacy protocols can't do MFA, so they're used for password spray. Microsoft's template: \"Block legacy authentication\".");
        }
        if (e.ConditionalAccessRead)
        {
            foreach (var p in mfaAll.Concat(mfaAdmins).DistinctBy(p => p.Id))
            {
                var holders = e.Assignments.Where(a => e.IsPrivileged(a.RoleDefinitionId)).Select(a => a.PrincipalId).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var excluded = p.ExcludeUsers.Concat(p.ExcludeGroups).Where(holders.Contains).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                var roles = p.ExcludeRoles.Where(e.IsPrivileged).ToList();
                if (roles.Count > 0)
                    Add("CA-EXCLUDES-ROLES", Severity.Medium, p.Id, $"\"{p.DisplayName}\" excludes admin roles",
                        $"The MFA policy \"{p.DisplayName}\" excludes {string.Join(", ", roles.Select(e.RoleName))}, so those admins can sign in with a password only.");
                if (excluded.Count > 0)
                    Add("CA-EXCLUDES-ADMINS", Severity.Low, p.Id, $"\"{p.DisplayName}\" excludes {excluded.Count} admin{(excluded.Count == 1 ? "" : "s")}",
                        $"The MFA policy \"{p.DisplayName}\" excludes {string.Join(", ", excluded.Select(x => AccessAnalyzer.Label(r.Principal(x), null, x)))}, who hold privileged Entra roles. " +
                        "That's right for emergency (break-glass) accounts. Check every one is, and that their sign-ins are monitored.", inferred: true);
            }
            var reportOnly = e.Policies.Where(p => p.ReportOnly).ToList();
            if (reportOnly.Count > 0)
                Add("CA-REPORT-ONLY", Severity.Low, "conditional-access/report-only", $"{reportOnly.Count} Conditional Access polic{(reportOnly.Count == 1 ? "y is" : "ies are")} report-only",
                    $"{string.Join(", ", reportOnly.Select(p => $"\"{p.DisplayName}\""))} only log what they would do. Turn them on once the sign-in logs show the impact, or remove them.");
            var off = e.Policies.Where(p => !p.Enabled && !p.ReportOnly).ToList();
            if (off.Count > 0)
                Add("CA-DISABLED", Severity.Info, "conditional-access/off", $"{off.Count} Conditional Access polic{(off.Count == 1 ? "y is" : "ies are")} off",
                    $"{string.Join(", ", off.Select(p => $"\"{p.DisplayName}\""))} {(off.Count == 1 ? "is" : "are")} off. Remove policies that are no longer needed so the list reflects what is enforced.");
        }
        // 5. Conditional Access gaps that the checks above don't cover.
        if (e.ConditionalAccessRead && e.SecurityDefaults != true)
            foreach (var g in CaCoverage(e).Where(g => g.Status is CaGapStatus.Missing or CaGapStatus.ReportOnly && g.Code is not null))
                Add(g.Code!, g.Status == CaGapStatus.ReportOnly ? Severity.Low : g.Severity, $"conditional-access/{g.Key}", g.Status == CaGapStatus.ReportOnly ? $"{g.Scenario}: report-only" : $"No policy: {g.Scenario}",
                    g.Status == CaGapStatus.ReportOnly ? $"Only report-only policies cover this ({string.Join(", ", g.Policies.Select(p => $"\"{p}\""))}). {g.Why}" : g.Why, inferred: g.Inferred);

        // 6. Authentication methods.
        AnalyzeAuthMethods(r, e, Add);

        list.AddRange(EntraLeastPrivilege.Analyze(r));
        list.AddRange(EntraTenant.Findings(e));
        return list;
    }

    // ---------- authentication methods ----------

    /// <summary>Privileged Entra role holders (active or eligible) who are users, with their registration when read.</summary>
    public static List<(string Id, string Label, UserRegistration? Registration)> PrivilegedUsers(AccessReport r, EntraReport e)
    {
        var registrations = e.Registrations.GroupBy(u => u.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        return e.Assignments.Where(a => e.IsPrivileged(a.RoleDefinitionId) && r.Principal(a.PrincipalId) is not ({ Found: false } or { Enabled: false }))
            .GroupBy(a => a.PrincipalId.ToLowerInvariant())
            .Select(g => (Id: g.Key, Label: Label(r, g.First()), Registration: registrations.GetValueOrDefault(g.Key), Kind: KindOf(r, g.First())))
            // The registration report only lists users, so a row there means a user.
            .Where(x => x.Registration is not null || x.Kind == PrincipalKind.User)
            .Select(x => (x.Id, x.Label, x.Registration)).ToList();
    }

    private static string Names(IEnumerable<string> names, int max = 8)
    {
        var all = names.ToList();
        return all.Count <= max ? string.Join(", ", all) : $"{string.Join(", ", all.Take(max))} and {all.Count - max} more";
    }

    private static void AnalyzeAuthMethods(AccessReport r, EntraReport e, Action<string, Severity, string, string, string, bool> add)
    {
        if (e.RegistrationRead && e.Totals().Users > 0)
        {
            var admins = PrivilegedUsers(r, e).Where(x => x.Registration is not null).ToList();
            var noMfa = admins.Where(x => !x.Registration!.MfaCapable).ToList();
            if (noMfa.Count > 0)
                add("AUTH-ADMIN-NO-MFA", Severity.High, "auth-methods/admins-no-mfa", $"{noMfa.Count} admin{(noMfa.Count == 1 ? " has" : "s have")} no MFA method",
                    $"{Names(noMfa.Select(x => x.Label))} hold{(noMfa.Count == 1 ? "s" : "")} or {(noMfa.Count == 1 ? "is" : "are")} eligible for a privileged Entra role but {(noMfa.Count == 1 ? "hasn't" : "haven't")} registered a method that can do MFA. " +
                    "Whoever signs in first with the password can register their own. Register a phishing-resistant method for them, or block their sign-in until they do.", false);
            var weak = admins.Where(x => x.Registration!.MfaCapable && !x.Registration.PhishingResistant).ToList();
            if (weak.Count > 0)
                add("AUTH-ADMIN-PHISHABLE", weak.Any(x => x.Registration!.OnlyWeakMethods) ? Severity.Medium : Severity.Low, "auth-methods/admins-phishable",
                    $"{weak.Count} admin{(weak.Count == 1 ? " has" : "s have")} no phishing-resistant method",
                    $"{Names(weak.Select(x => $"{x.Label} ({x.Registration!.MethodsText})"))}. Push, codes, SMS and calls can be relayed by a fake sign-in page. " +
                    "Microsoft recommends passkeys (FIDO2), Windows Hello for Business or certificates for admins, enforced with a phishing-resistant authentication strength.", false);

            var t = e.Totals();
            var without = e.Registrations.Where(u => !u.Guest && !u.MfaCapable).ToList();
            if (t.MembersWithoutMfa > 0 && t.Members > 0)
            {
                var pct = 100.0 * t.MembersWithoutMfa / t.Members;
                add("AUTH-USERS-NO-MFA", pct >= 10 ? Severity.Medium : Severity.Low, "auth-methods/users-no-mfa",
                    $"{t.MembersWithoutMfa:N0} of {t.Members:N0} members ({pct:0.#}%) have no MFA method",
                    $"They can sign in with a password only wherever Conditional Access doesn't require MFA, and an attacker with the password can register their own method. " +
                    $"Run a registration campaign, or require MFA registration with Conditional Access (\"Register security information\"). For example: {Names(without.Select(u => u.UserPrincipalName.Length > 0 ? u.UserPrincipalName : u.Id), 5)}.", false);
            }
        }
        if (e.AuthMethodsPolicyRead && e.AuthMethods.Count > 0)
        {
            var weakOn = e.AuthMethods.Where(m => m.Enabled && AuthMethods.WeakPolicyMethods.Contains(m.Id, StringComparer.OrdinalIgnoreCase)).ToList();
            if (weakOn.Count > 0)
                add("AUTH-WEAK-METHODS", Severity.Low, "auth-methods/policy-weak", $"{string.Join(" and ", weakOn.Select(m => m.DisplayName))} {(weakOn.Count == 1 ? "is" : "are")} allowed",
                    $"{string.Join(" and ", weakOn.Select(m => $"{m.DisplayName} ({m.TargetText})"))} can be used to sign in. Codes by phone are open to SIM swap and phishing. " +
                    "Move users to Microsoft Authenticator or passkeys, then turn these off or limit them to a group that needs them.", false);
            if (!e.AuthMethods.Any(m => m.Enabled && AuthMethods.StrongPolicyMethods.Contains(m.Id, StringComparer.OrdinalIgnoreCase)))
                add("AUTH-NO-PHISHING-RESISTANT", Severity.Low, "auth-methods/policy-strong", "No phishing-resistant method is turned on",
                    "Neither passkeys (FIDO2) nor certificate-based authentication is on in the authentication methods policy, so admins can't register a phishing-resistant method (Windows Hello for Business is managed separately). " +
                    "Turn on passkeys for at least the admins.", true);
            if (e.AuthMethodsMigration is { Length: > 0 } m && !m.Equals("migrationComplete", StringComparison.OrdinalIgnoreCase))
                add("AUTH-LEGACY-POLICIES", Severity.Info, "auth-methods/migration", "Legacy MFA and SSPR method settings still apply",
                    $"The authentication methods policy migration is \"{m}\". Until it's complete, the legacy per-user MFA and SSPR method settings apply too, so what's allowed is the union of both. " +
                    "Finish the migration in Entra ID, Authentication methods, Policies.", false);
        }
    }

    // ---------- Conditional Access coverage ----------

    /// <summary>The "Microsoft Azure Management" app, which covers the portal, ARM, CLI and PowerShell.</summary>
    public const string AzureManagementApp = "797f4846-ba00-4fd7-ba43-dac1f8f63013";
    public const string RegisterSecurityInfo = "urn:user:registersecurityinfo";

    /// <summary>
    /// What Microsoft's baseline Conditional Access policies cover, and where there's a gap: for each scenario, the
    /// enabled policies that cover it, or the report-only ones, or none.
    /// </summary>
    public static List<CaGap> CaCoverage(EntraReport e)
    {
        var gaps = new List<CaGap>();
        void Scenario(string key, string scenario, string? code, Severity sev, Func<CaPolicy, bool> covers, string why, bool inferred = false)
        {
            var on = e.Policies.Where(p => p.Enabled && covers(p)).Select(p => p.DisplayName).ToList();
            var report = e.Policies.Where(p => p.ReportOnly && covers(p)).Select(p => p.DisplayName).ToList();
            var status = on.Count > 0 ? CaGapStatus.Covered : report.Count > 0 ? CaGapStatus.ReportOnly : CaGapStatus.Missing;
            gaps.Add(new CaGap(key, scenario, status, on.Count > 0 ? on : report, code, sev, why, inferred));
        }
        bool Mfa(CaPolicy p) => p.RequiresMfa && p.Unconditional;
        bool Admins(CaPolicy p) => p.AllUsers || p.IncludeRoles.Contains(EntraRoles.GlobalAdministrator, StringComparer.OrdinalIgnoreCase);

        Scenario("admins", "MFA for admins", null, Severity.High, p => Mfa(p) && p.AllApps && Admins(p),
            "Admin accounts are the first target of phishing and password spray.");
        Scenario("all-users", "MFA for all users", null, Severity.Medium, p => Mfa(p) && p.AllApps && p.AllUsers,
            "Policies limited by location, platform or risk leave other sign-ins with a password only.");
        Scenario("guests", "MFA for guests", "CA-NO-MFA-GUESTS", Severity.Medium, p => (Mfa(p) || p.Blocks && p.Unconditional) && p.AllApps && (p.AllUsers || p.IncludesGuests) && !p.ExcludesGuests,
            "No enabled policy requires MFA for guests and external users on every app. Their home directory may not ask for it. Microsoft's template: \"Require multifactor authentication for guest access\".");
        Scenario("azure-management", "MFA for Azure management", "CA-NO-MFA-AZURE", Severity.Medium,
            p => Mfa(p) && p.AllUsers && (p.AllApps || p.IncludeApplications.Contains(AzureManagementApp, StringComparer.OrdinalIgnoreCase)) && !p.ExcludeApplications.Contains(AzureManagementApp, StringComparer.OrdinalIgnoreCase),
            "No enabled policy requires MFA for everyone signing in to Azure management (the portal, CLI, PowerShell and ARM). Anyone with an Azure role could manage resources with a password only. Microsoft's template: \"Require multifactor authentication for Azure management\".");
        Scenario("legacy", "Block legacy authentication", null, Severity.Medium, p => p.Blocks && (p.AllUsers || p.IncludeRoles.Count > 0)
            && p.ClientAppTypes.Contains("exchangeActiveSync", StringComparer.OrdinalIgnoreCase) && p.ClientAppTypes.Contains("other", StringComparer.OrdinalIgnoreCase),
            "Legacy protocols can't do MFA, so they're used for password spray.");
        Scenario("sign-in-risk", "Act on risky sign-ins", "CA-NO-SIGNIN-RISK", Severity.Low, p => p.SignInRisk.Count > 0 && (p.RequiresMfa || p.Blocks) && p.AllUsers,
            "No enabled policy asks for MFA or blocks when Entra ID Protection rates a sign-in as risky. This needs Entra ID P2; without it, there's nothing to turn on. Microsoft's template: \"Require multifactor authentication for risky sign-ins\".", inferred: true);
        Scenario("user-risk", "Act on risky users", "CA-NO-USER-RISK", Severity.Low, p => p.UserRisk.Count > 0 && (p.Blocks || p.Grant.Contains("passwordChange", StringComparer.OrdinalIgnoreCase) || p.RequiresMfa) && p.AllUsers,
            "No enabled policy makes a user rated high risk (leaked credentials, for example) change their password or blocks them. This needs Entra ID P2. Microsoft's template: \"Require password change for high-risk users\".", inferred: true);
        Scenario("register-security-info", "Protect security info registration", "CA-NO-REGISTRATION-PROTECTION", Severity.Low,
            p => p.UserActions.Contains(RegisterSecurityInfo, StringComparer.OrdinalIgnoreCase) && (p.RequiresMfa || p.Blocks || p.IncludeLocations.Count > 0 || p.Grant.Count > 0) && p.AllUsers,
            "No enabled policy controls where or how users register MFA methods. Someone with a stolen password could register their own method from anywhere. Microsoft's template: \"Securing security info registration\".");
        return gaps;
    }

    /// <summary>"412 of 450 members can do MFA (30 with a phishing-resistant method) · 6 of 9 methods on".</summary>
    public static string AuthSummary(EntraReport e)
    {
        var parts = new List<string>();
        if (e.RegistrationRead)
        {
            var t = e.Totals();
            parts.Add($"{t.MembersMfaCapable:N0} of {t.Members:N0} members can do MFA ({t.MembersPhishingResistant:N0} with a phishing-resistant method){(e.RegistrationTruncated ? ", first users only" : "")}");
        }
        else parts.Add("MFA registration not readable");
        if (e.AuthMethodsPolicyRead) parts.Add($"{e.AuthMethods.Count(m => m.Enabled)} of {e.AuthMethods.Count} sign-in methods on");
        return string.Join(" · ", parts);
    }

    public static string Hours(TimeSpan t) => t.TotalHours >= 1 && t.TotalHours == Math.Floor(t.TotalHours) ? $"{t.TotalHours:0} hour{(t.TotalHours == 1 ? "" : "s")}" : $"{t.TotalMinutes:0} minutes";

    /// <summary>A short line for the summary: role holders, PIM and Conditional Access.</summary>
    public static string Summary(AccessReport r)
    {
        if (r.Entra is not { } e) return "Entra roles weren't read.";
        var parts = new List<string>();
        if (e.RolesRead)
        {
            var active = e.Assignments.Count(a => a.State == AssignmentState.Active);
            var eligible = e.Assignments.Count(a => a.State == AssignmentState.Eligible);
            parts.Add($"{active} active Entra role assignment{(active == 1 ? "" : "s")}{(e.PimRead ? $", {eligible} eligible" : "")}");
        }
        else parts.Add("Entra roles not readable");
        parts.Add(e.ConditionalAccessRead ? $"{e.Policies.Count(p => p.Enabled)} of {e.Policies.Count} Conditional Access policies on" : "Conditional Access not readable");
        if (e.SecurityDefaults == true) parts.Add("security defaults on");
        if (e.RegistrationRead || e.AuthMethodsPolicyRead) parts.Add(AuthSummary(e));
        if (e.AuditRead == true) parts.Add($"audit log read for {e.Activity.Count} role holder{(e.Activity.Count == 1 ? "" : "s")} ({e.AuditDays} days)");
        return string.Join(" · ", parts);
    }
}
