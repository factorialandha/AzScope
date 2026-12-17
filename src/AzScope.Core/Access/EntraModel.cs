namespace AzScope.Core.Access;

/// <summary>
/// Entra ID (directory) roles, their PIM settings, and Conditional Access, read from Microsoft Graph as the signed-in
/// user. Each part says whether it could be read and why not: a missing permission or licence is a note, not a failure.
/// </summary>
public sealed class EntraReport
{
    public string TenantId { get; set; } = "";
    /// <summary>The tenant's name as the tenant list gave it ("Contoso (contoso.onmicrosoft.com)"), when it was scanned from a pick.</summary>
    public string TenantName { get; set; } = "";
    public bool RolesRead { get; set; }
    public string? RolesNote { get; set; }
    /// <summary>PIM eligible and activated directory roles were readable (needs Entra ID P2 to have any).</summary>
    public bool PimRead { get; set; }
    public string? PimNote { get; set; }
    /// <summary>The app that read PIM eligibility when the main sign-in couldn't (Microsoft Graph Command Line Tools), or null.</summary>
    public string? PimVia { get; set; }
    public bool RoleSettingsRead { get; set; }
    public string? RoleSettingsNote { get; set; }
    public bool ConditionalAccessRead { get; set; }
    public string? ConditionalAccessNote { get; set; }
    /// <summary>Security defaults (Microsoft's baseline MFA), when it could be read. Null when not known.</summary>
    public bool? SecurityDefaults { get; set; }

    public List<EntraRoleDef> Roles { get; set; } = [];
    public List<EntraAssignment> Assignments { get; set; } = [];
    public List<EntraRoleSetting> RoleSettings { get; set; } = [];
    public List<CaPolicy> Policies { get; set; } = [];

    /// <summary>The authentication methods policy: which sign-in methods the tenant allows, and for whom.</summary>
    public bool AuthMethodsPolicyRead { get; set; }
    public string? AuthMethodsPolicyNote { get; set; }
    public List<AuthMethodSetting> AuthMethods { get; set; } = [];
    /// <summary>preMigration, migrationInProgress or migrationComplete (the legacy MFA and SSPR policies stop applying).</summary>
    public string? AuthMethodsMigration { get; set; }

    /// <summary>Who has registered which methods (the authentication methods registration report). Enabled users only.</summary>
    public bool RegistrationRead { get; set; }
    public string? RegistrationNote { get; set; }
    public List<UserRegistration> Registrations { get; set; } = [];
    /// <summary>The report had more users than <see cref="EntraDiscovery.MaxRegistrations"/>, so only the first were read.</summary>
    public bool RegistrationTruncated { get; set; }
    /// <summary>
    /// Counts over every user read. <see cref="Registrations"/> keeps only the users worth reviewing (admins, privileged
    /// role holders and members without MFA), so the file doesn't hold every user's name. Null in files from before.
    /// </summary>
    public RegistrationTotals? RegistrationTotals { get; set; }

    /// <summary>The counts, or for an older file that kept every user, counted from its rows.</summary>
    public RegistrationTotals Totals() => RegistrationTotals ?? RegistrationTotals.Of(Registrations);

    public UserRegistration? Registration(string userId) => Registrations.FirstOrDefault(u => u.Id.Equals(userId, StringComparison.OrdinalIgnoreCase));

    /// <summary>Who may consent to apps and invite guests, and what guests can see. Null when not read (or a file from before).</summary>
    public TenantSettings? TenantSettings { get; set; }
    public string? TenantSettingsNote { get; set; }
    /// <summary>Service principals holding high-risk Microsoft Graph application permissions. Null in files from before.</summary>
    public bool? AppPermissionsRead { get; set; }
    public string? AppPermissionsNote { get; set; }
    public List<AppPermissionGrant> AppPermissions { get; set; } = [];
    public List<AppOwner> AppOwners { get; set; } = [];
    /// <summary>Service principal ids whose owner lists were read (at most EntraTenant.MaxApps of them).</summary>
    public List<string> AppOwnersRead { get; set; } = [];
    /// <summary>Service principal ids of apps registered in another tenant: their publisher holds the app registration and credentials.</summary>
    public List<string> ExternalApps { get; set; } = [];

    /// <summary>Whether the directory audit log was read for role holders (null when it wasn't asked for).</summary>
    public bool? AuditRead { get; set; }
    public string? AuditNote { get; set; }
    /// <summary>The audit log was read from this time (midnight UTC, the given number of days back) to the read.</summary>
    public DateTimeOffset? AuditSince { get; set; }
    public int AuditDays { get; set; }
    /// <summary>What each Entra role holder changed in the directory, from the audit log.</summary>
    public List<PrincipalActivity> Activity { get; set; } = [];

    /// <summary>
    /// The log looks shorter than the window asked for: it has entries, but none older than 8 days. Without Entra ID P1
    /// the directory audit log only keeps 7 days.
    /// </summary>
    /// Measured from the end of the window (the collection day), never from when the snapshot is opened.
    public bool AuditLooksShort() =>
        AuditDays > 8 && AuditSince is { } since
        && Activity.Where(a => a.FromGraph).Select(a => a.OldestEntry).Where(d => d is not null).DefaultIfEmpty(null).Min() is { } oldest
        && oldest > since.AddDays(AuditDays - 8);

    /// <summary>The days one person's log covers: their own window when read from a workspace, else the report's.</summary>
    public int DaysFor(PrincipalActivity a) => !a.FromGraph && a.Days > 0 ? a.Days : AuditLooksShort() ? 7 : AuditDays > 0 ? AuditDays : a.Days > 0 ? a.Days : 30;

    /// <summary>"the last 30 days", or for a workspace read "the last 90 days (Log Analytics: name)".</summary>
    public string WindowTextFor(PrincipalActivity a) => !a.FromGraph && a.Days > 0 ? $"the last {a.Days} days ({a.Source})" : AuditWindowText();

    /// <summary>"the last 30 days", or the 7-day caveat when the log looks short.</summary>
    public string AuditWindowText() => AuditLooksShort()
        ? "the last 7 days (the log's limit without Entra ID P1; no older entries came back)"
        : $"the last {AuditDays} days";

    public EntraRoleDef? Role(string id) => Roles.FirstOrDefault(r => r.Id.Equals(id, StringComparison.OrdinalIgnoreCase) || r.TemplateId.Equals(id, StringComparison.OrdinalIgnoreCase));

    public string RoleName(string id) => Role(id)?.DisplayName is { Length: > 0 } n ? n : EntraRoles.KnownName(id) ?? $"Unknown role {id}";

    /// <summary>Whether a role is privileged: the directory says so, or it is on Microsoft's list of privileged roles.</summary>
    public bool IsPrivileged(string roleId) => Role(roleId)?.IsPrivileged ?? EntraRoles.Privileged.Contains(Role(roleId)?.TemplateId is { Length: > 0 } t ? t : roleId);

    public IEnumerable<string> Notes()
    {
        foreach (var n in new[] { RolesNote, PimNote, RoleSettingsNote, ConditionalAccessNote, AuthMethodsPolicyNote, RegistrationNote, AuditNote }.Distinct())
            if (n is { Length: > 0 }) yield return n;
    }
}

public sealed class EntraRoleDef
{
    public string Id { get; set; } = "";
    public string TemplateId { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Description { get; set; } = "";
    public bool IsBuiltIn { get; set; } = true;
    /// <summary>The directory's own isPrivileged flag, when it returned one.</summary>
    public bool? IsPrivileged { get; set; }
    /// <summary>Allowed resource actions (rolePermissions), for the least-privilege review.</summary>
    public List<string> Actions { get; set; } = [];
}

public sealed class EntraAssignment
{
    public string Id { get; set; } = "";
    public string RoleDefinitionId { get; set; } = "";
    public string RoleName { get; set; } = "";
    public string PrincipalId { get; set; } = "";
    /// <summary>User, Group or ServicePrincipal (from the principal's @odata.type), or empty when not known.</summary>
    public string PrincipalType { get; set; } = "";
    public string? PrincipalHint { get; set; }
    /// <summary>"/" for the whole directory, or an administrative unit or object.</summary>
    public string DirectoryScopeId { get; set; } = "/";
    public AssignmentState State { get; set; }
    public bool PimActivated { get; set; }
    public DateTimeOffset? StartsAt { get; set; }
    public DateTimeOffset? EndsAt { get; set; }
    /// <summary>Direct, or Group when it comes through a role-assignable group (PIM instances only).</summary>
    public string? MemberType { get; set; }

    public string ScopeText => DirectoryScopeId is "/" or "" ? "Directory" : DirectoryScopeId.StartsWith("/administrativeUnits/", StringComparison.OrdinalIgnoreCase) ? $"Administrative unit {DirectoryScopeId.Split('/')[^1]}" : DirectoryScopeId;
}

/// <summary>A role's PIM settings (its role management policy). Null fields weren't in the policy.</summary>
public sealed class EntraRoleSetting
{
    public string RoleDefinitionId { get; set; } = "";
    public string RoleName { get; set; } = "";
    public TimeSpan? MaxActivation { get; set; }
    public bool RequiresMfa { get; set; }
    /// <summary>Activation needs a Conditional Access authentication context (which usually requires MFA).</summary>
    public bool RequiresAuthContext { get; set; }
    public bool RequiresJustification { get; set; }
    public bool RequiresTicket { get; set; }
    public bool RequiresApproval { get; set; }
    /// <summary>Admins may make eligible assignments that never expire.</summary>
    public bool PermanentEligibleAllowed { get; set; }
    /// <summary>Admins may make active assignments that never expire.</summary>
    public bool PermanentActiveAllowed { get; set; }
}

/// <summary>A Conditional Access policy: who it covers, what it requires, and whether it is on.</summary>
public sealed class CaPolicy
{
    public string Id { get; set; } = "";
    public string DisplayName { get; set; } = "";
    /// <summary>enabled, disabled, or enabledForReportingButNotEnforced.</summary>
    public string State { get; set; } = "";
    public List<string> IncludeUsers { get; set; } = [];
    public List<string> ExcludeUsers { get; set; } = [];
    public List<string> IncludeGroups { get; set; } = [];
    public List<string> ExcludeGroups { get; set; } = [];
    public List<string> IncludeRoles { get; set; } = [];
    public List<string> ExcludeRoles { get; set; } = [];
    /// <summary>Guests and external users included or excluded (the policy names kinds, not ids).</summary>
    public bool IncludesGuests { get; set; }
    public bool ExcludesGuests { get; set; }
    public List<string> IncludeApplications { get; set; } = [];
    public List<string> ExcludeApplications { get; set; } = [];
    public List<string> UserActions { get; set; } = [];
    public List<string> ClientAppTypes { get; set; } = [];
    public List<string> IncludeLocations { get; set; } = [];
    public List<string> ExcludeLocations { get; set; } = [];
    public List<string> UserRisk { get; set; } = [];
    public List<string> SignInRisk { get; set; } = [];
    public List<string> Platforms { get; set; } = [];
    /// <summary>block, mfa, compliantDevice, domainJoinedDevice, passwordChange, …</summary>
    public List<string> Grant { get; set; } = [];
    public string GrantOperator { get; set; } = "OR";
    public string? AuthenticationStrength { get; set; }
    public List<string> Session { get; set; } = [];

    public bool Enabled => State.Equals("enabled", StringComparison.OrdinalIgnoreCase);
    public bool ReportOnly => State.Equals("enabledForReportingButNotEnforced", StringComparison.OrdinalIgnoreCase);
    public bool Blocks => Grant.Contains("block", StringComparer.OrdinalIgnoreCase);
    /// <summary>Requires MFA: the mfa grant or an authentication strength, alone or with AND.</summary>
    public bool RequiresMfa => AuthenticationStrength is not null || (Grant.Contains("mfa", StringComparer.OrdinalIgnoreCase) && (Grant.Count == 1 || GrantOperator.Equals("AND", StringComparison.OrdinalIgnoreCase)));
    public bool AllUsers => IncludeUsers.Contains("All", StringComparer.OrdinalIgnoreCase);
    public bool AllApps => IncludeApplications.Contains("All", StringComparer.OrdinalIgnoreCase);
    /// <summary>Applies whatever the sign-in: no location, risk, platform or client-app condition narrows it.</summary>
    public bool Unconditional => IncludeLocations.Count == 0 && UserRisk.Count == 0 && SignInRisk.Count == 0 && Platforms.Count == 0
                                 && (ClientAppTypes.Count == 0 || ClientAppTypes.Contains("all", StringComparer.OrdinalIgnoreCase));

    public string StateText => Enabled ? "On" : ReportOnly ? "Report-only" : "Off";
}

/// <summary>One sign-in method in the authentication methods policy: on or off, and who it's for.</summary>
public sealed class AuthMethodSetting
{
    /// <summary>The policy's id for it: Fido2, MicrosoftAuthenticator, Sms, Voice, Email, SoftwareOath, TemporaryAccessPass, X509Certificate, …</summary>
    public string Id { get; set; } = "";
    public bool Enabled { get; set; }
    /// <summary>"all_users", or group ids, it applies to.</summary>
    public List<string> Targets { get; set; } = [];
    public List<string> ExcludeTargets { get; set; } = [];

    public string DisplayName => AuthMethods.PolicyName(Id);
    public bool AllUsers => Targets.Contains("all_users", StringComparer.OrdinalIgnoreCase);
    public string TargetText => !Enabled ? "" : AllUsers ? "All users" : Targets.Count == 0 ? "Nobody" : $"{Targets.Count} group{(Targets.Count == 1 ? "" : "s")}";
}

/// <summary>How many users the registration report covered, and how many of them can do MFA.</summary>
public sealed class RegistrationTotals
{
    public int Members { get; set; }
    public int MembersMfaCapable { get; set; }
    public int MembersPhishingResistant { get; set; }
    public int MembersPasswordless { get; set; }
    public int Guests { get; set; }
    public int GuestsMfaCapable { get; set; }

    public int Users => Members + Guests;
    public int MembersWithoutMfa => Members - MembersMfaCapable;

    public void Add(UserRegistration u)
    {
        if (u.Guest) { Guests++; if (u.MfaCapable) GuestsMfaCapable++; return; }
        Members++;
        if (u.MfaCapable) MembersMfaCapable++;
        if (u.PhishingResistant) MembersPhishingResistant++;
        if (u.PasswordlessCapable) MembersPasswordless++;
    }

    public static RegistrationTotals Of(IEnumerable<UserRegistration> users)
    {
        var t = new RegistrationTotals();
        foreach (var u in users) t.Add(u);
        return t;
    }
}

/// <summary>One user's registered sign-in methods, from the registration report.</summary>
public sealed class UserRegistration
{
    public string Id { get; set; } = "";
    public string UserPrincipalName { get; set; } = "";
    public string DisplayName { get; set; } = "";
    /// <summary>member or guest.</summary>
    public string UserType { get; set; } = "";
    /// <summary>Entra says the user holds an admin role.</summary>
    public bool IsAdmin { get; set; }
    public bool MfaRegistered { get; set; }
    /// <summary>Registered a method that can do MFA and is allowed by policy.</summary>
    public bool MfaCapable { get; set; }
    public bool PasswordlessCapable { get; set; }
    public bool SsprRegistered { get; set; }
    public List<string> Methods { get; set; } = [];
    public string? DefaultMethod { get; set; }

    public bool Guest => UserType.Equals("guest", StringComparison.OrdinalIgnoreCase);
    public bool PhishingResistant => Methods.Any(AuthMethods.IsPhishingResistant);
    /// <summary>Its only MFA methods are phone or email codes, which can be phished or SIM-swapped.</summary>
    public bool OnlyWeakMethods => MfaCapable && Methods.Count > 0 && Methods.Where(m => !AuthMethods.IsPasswordOnly(m)).All(AuthMethods.IsWeak);
    public string MethodsText => Methods.Count == 0 ? "None" : string.Join(", ", Methods.Select(AuthMethods.MethodName));
}

/// <summary>Names and strengths of sign-in methods, as the registration report and the methods policy spell them.</summary>
public static class AuthMethods
{
    private static readonly Dictionary<string, string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        ["microsoftAuthenticatorPush"] = "Authenticator push",
        ["microsoftAuthenticatorPasswordless"] = "Authenticator passwordless",
        ["softwareOneTimePasscode"] = "Authenticator or app code",
        ["hardwareOneTimePasscode"] = "Hardware token code",
        ["fido2SecurityKey"] = "FIDO2 security key",
        ["passKeyDeviceBound"] = "Passkey",
        ["passKeyDeviceBoundAuthenticator"] = "Passkey (Authenticator)",
        ["passKeyDeviceBoundWindowsHello"] = "Passkey (Windows Hello)",
        ["passKeySynced"] = "Synced passkey",
        ["windowsHelloForBusiness"] = "Windows Hello for Business",
        ["macOsSecureEnclaveKey"] = "macOS Platform SSO",
        ["x509Certificate"] = "Certificate",
        ["x509CertificateSingleFactor"] = "Certificate",
        ["x509CertificateMultiFactor"] = "Certificate",
        ["temporaryAccessPass"] = "Temporary Access Pass",
        ["mobilePhone"] = "Mobile phone (SMS or call)",
        ["alternateMobilePhone"] = "Alternate mobile phone",
        ["officePhone"] = "Office phone",
        ["email"] = "Email",
        ["securityQuestion"] = "Security questions",
    };

    private static readonly Dictionary<string, string> PolicyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Fido2"] = "Passkeys (FIDO2)",
        ["MicrosoftAuthenticator"] = "Microsoft Authenticator",
        ["Sms"] = "SMS",
        ["Voice"] = "Voice call",
        ["Email"] = "Email one-time passcode",
        ["SoftwareOath"] = "Third-party software OATH tokens",
        ["HardwareOath"] = "Hardware OATH tokens",
        ["TemporaryAccessPass"] = "Temporary Access Pass",
        ["X509Certificate"] = "Certificate-based authentication",
        ["QRCodePin"] = "QR code",
    };

    public static string MethodName(string m) => Names.GetValueOrDefault(m) ?? m;
    public static string PolicyName(string id) => PolicyNames.GetValueOrDefault(id) ?? id;

    /// <summary>Bound to the device or a key, so a fake sign-in page can't relay it.</summary>
    public static bool IsPhishingResistant(string m) =>
        m.StartsWith("fido2", StringComparison.OrdinalIgnoreCase) || m.StartsWith("passKey", StringComparison.OrdinalIgnoreCase)
        || m.Equals("windowsHelloForBusiness", StringComparison.OrdinalIgnoreCase) || m.Equals("macOsSecureEnclaveKey", StringComparison.OrdinalIgnoreCase)
        || m.Equals("x509CertificateMultiFactor", StringComparison.OrdinalIgnoreCase);

    /// <summary>Codes sent by phone or email: phishable, and open to SIM swap.</summary>
    public static bool IsWeak(string m) => m is not null && (m.Contains("Phone", StringComparison.OrdinalIgnoreCase) || m.Equals("email", StringComparison.OrdinalIgnoreCase));

    /// <summary>Used for password reset only, not as a second factor.</summary>
    public static bool IsPasswordOnly(string m) => m.Equals("securityQuestion", StringComparison.OrdinalIgnoreCase);

    /// <summary>Policy methods that only send a code by phone.</summary>
    public static readonly string[] WeakPolicyMethods = ["Sms", "Voice"];
    public static readonly string[] StrongPolicyMethods = ["Fido2", "X509Certificate"];
}

/// <summary>One role holder's directory changes in the audit window: what they did, how often, and when last.</summary>
public sealed class PrincipalActivity
{
    public string PrincipalId { get; set; } = "";
    /// <summary>Successful changes they made (self-service and PIM activations not counted).</summary>
    public int Changes { get; set; }
    /// <summary>The log had more pages than were read, so the counts are a lower bound.</summary>
    public bool Truncated { get; set; }
    public DateTimeOffset? LastChange { get; set; }
    /// <summary>The oldest entry the log returned for them (any result), to tell how far back the log goes.</summary>
    public DateTimeOffset? OldestEntry { get; set; }
    public List<ActivityCount> Activities { get; set; } = [];
    /// <summary>How many log entries were read for them (any result).</summary>
    public int Entries { get; set; }
    /// <summary>Where it was read from: empty or <see cref="GraphSource"/> for Microsoft Graph, else "Log Analytics: workspace".</summary>
    public string Source { get; set; } = "";
    /// <summary>This person's window, when it was read on demand (a full read uses the report's).</summary>
    public DateTimeOffset? Since { get; set; }
    public int Days { get; set; }
    /// <summary>Why the read stopped before the end of the window (throttled, cancelled, the entry ceiling), or null.</summary>
    public string? Stopped { get; set; }

    public const string GraphSource = "Microsoft Graph";
    public bool FromGraph => Source.Length == 0 || Source == GraphSource;
}

public sealed class ActivityCount
{
    public string Category { get; set; } = "";
    public string Activity { get; set; } = "";
    public int Count { get; set; }
    public DateTimeOffset? Last { get; set; }
}

public static class EntraRoles
{
    public const string GlobalAdministrator = "62e90394-69f5-4237-9190-012177145e10";
    public const string PrivilegedRoleAdministrator = "e8611ab8-c189-46e8-94e1-60213ab1f814";
    public const string PrivilegedAuthenticationAdministrator = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13";
    public const string SecurityAdministrator = "194ae4cb-b126-40b2-bd5b-6091b380977d";
    public const string ConditionalAccessAdministrator = "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9";
    public const string UserAdministrator = "fe930be7-5e62-47db-91af-98c3a49a38b1";
    public const string GroupsAdministrator = "fdd7a751-b60b-444a-984c-02652fe8fa1c";
    public const string GlobalReader = "f2ef992c-3afb-46b9-b7cf-a126ee74c451";
    public const string HelpdeskAdministrator = "729827e3-9c14-49f7-bb1b-9608f156bbb8";
    public const string AuthenticationAdministrator = "c4e39bd9-1100-46d3-8c65-fb160da0071f";
    public const string ApplicationAdministrator = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3";
    public const string CloudDeviceAdministrator = "7698a772-787b-4ac8-901f-60d6b08affd2";
    public const string CloudApplicationAdministrator = "158c047a-c907-4556-b7ef-446551a6b5f7";
    public const string HybridIdentityAdministrator = "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2";
    public const string SecurityOperator = "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f";
    public const string SecurityReader = "5d6b6bb7-de71-4623-b4af-96380a352509";
    public const string ReportsReader = "4a5d8f65-41da-4de4-8968-e035b65339cf";
    public const string AuthenticationExtensibilityAdministrator = "25a516ed-2fa0-40ea-a2d0-12923a21473a";
    public const string ExternalIdUserFlowAdministrator = "6e591065-9bad-43ed-90f3-e9424366d2f0";
    public const string ExternalIdUserFlowAttributeAdministrator = "0f971eea-41eb-4569-a71e-57bb8a3eff1e";
    public const string ExternalIdentityProviderAdministrator = "be2f45a1-457d-42af-a067-6ec1fa63bc45";
    public const string B2CIefPolicyAdministrator = "3edaf663-341e-4475-9f94-5c398ef6c070";
    public const string B2CIefKeysetAdministrator = "aaf43236-0c0d-4d5f-883a-6955382ac081";
    public const string DomainNameAdministrator = "8329153b-31d0-4727-b945-745eb3bc5f31";
    public const string OrganizationalBrandingAdministrator = "92ed04bf-c94a-4b82-9729-b799a7a4c178";
    public const string BillingAdministrator = "b0f54661-2d74-4c50-afa3-1ec803f12efe";
    public const string AuthenticationPolicyAdministrator = "0526716b-113d-4c15-b2c8-68e3c22b9f80";
    public const string LifecycleWorkflowsAdministrator = "59d46f88-662b-457b-bceb-5c3809e5908f";
    public const string GlobalSecureAccessAdministrator = "ac434307-12b9-4fa1-a708-88bf58caabc1";
    public const string IoTDeviceAdministrator = "2ea5ce4c-b2d8-4668-bd81-3680bd2d227a";
    /// <summary>Not a role: a read that any member of the tenant can do, so it needs no admin role.</summary>
    public const string NoAdminRole = "no-admin-role";
    /// <summary>Not an Entra role: PIM for Azure resources needs an Azure role (Owner or User Access Administrator) on the resource.</summary>
    public const string AzureResourceRole = "azure-resource-role";

    /// <summary>Not Entra roles: a person's activities that need these don't count towards the Entra roles they need.</summary>
    public static bool IsNotEntraRole(string? id) => id is NoAdminRole or AzureResourceRole;
    public const string IdentityGovernanceAdministrator = "45d8d3c5-c802-45c6-b32a-1d70b5e1e86e";

    /// <summary>Microsoft's privileged roles, used when the directory doesn't return isPrivileged.</summary>
    public static readonly Dictionary<string, string> PrivilegedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        [GlobalAdministrator] = "Global Administrator",
        [PrivilegedRoleAdministrator] = "Privileged Role Administrator",
        [PrivilegedAuthenticationAdministrator] = "Privileged Authentication Administrator",
        [SecurityAdministrator] = "Security Administrator",
        [ConditionalAccessAdministrator] = "Conditional Access Administrator",
        [UserAdministrator] = "User Administrator",
        ["29232cdf-9323-42fd-ade2-1d097af3e4de"] = "Exchange Administrator",
        ["f28a1f50-f6e7-4571-818b-6a12f2af6b6c"] = "SharePoint Administrator",
        ["9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"] = "Application Administrator",
        ["158c047a-c907-4556-b7ef-446551a6b5f7"] = "Cloud Application Administrator",
        ["c4e39bd9-1100-46d3-8c65-fb160da0071f"] = "Authentication Administrator",
        ["729827e3-9c14-49f7-bb1b-9608f156bbb8"] = "Helpdesk Administrator",
        ["3a2c62db-5318-420d-8d74-23affee5d9d5"] = "Intune Administrator",
        ["8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2"] = "Hybrid Identity Administrator",
        ["9360feb5-f418-4baa-8175-e2a00bac4301"] = "Directory Writers",
        ["e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8"] = "Partner Tier2 Support",
        [DomainNameAdministrator] = "Domain Name Administrator",
        [B2CIefKeysetAdministrator] = "B2C IEF Keyset Administrator",
        [ExternalIdentityProviderAdministrator] = "External Identity Provider Administrator",
        [LifecycleWorkflowsAdministrator] = "Lifecycle Workflows Administrator",
    };

    public static readonly HashSet<string> Privileged = new(PrivilegedNames.Keys, StringComparer.OrdinalIgnoreCase);

    /// <summary>The roles whose activation should need approval: they can take over the tenant.</summary>
    public static readonly HashSet<string> TenantTakeover = new(StringComparer.OrdinalIgnoreCase) { GlobalAdministrator, PrivilegedRoleAdministrator, PrivilegedAuthenticationAdministrator };

    private static readonly Dictionary<string, string> OtherNames = new(StringComparer.OrdinalIgnoreCase)
    {
        [GroupsAdministrator] = "Groups Administrator",
        [GlobalReader] = "Global Reader",
        [CloudDeviceAdministrator] = "Cloud Device Administrator",
        [NoAdminRole] = "No admin role needed",
        [AzureResourceRole] = "Azure role on the resource (not Entra)",
        [SecurityOperator] = "Security Operator",
        [SecurityReader] = "Security Reader",
        [ReportsReader] = "Reports Reader",
        [AuthenticationExtensibilityAdministrator] = "Authentication Extensibility Administrator",
        [ExternalIdUserFlowAdministrator] = "External ID User Flow Administrator",
        [IdentityGovernanceAdministrator] = "Identity Governance Administrator",
        [ExternalIdUserFlowAttributeAdministrator] = "External ID User Flow Attribute Administrator",
        [B2CIefPolicyAdministrator] = "B2C IEF Policy Administrator",
        [OrganizationalBrandingAdministrator] = "Organizational Branding Administrator",
        [BillingAdministrator] = "Billing Administrator",
        [AuthenticationPolicyAdministrator] = "Authentication Policy Administrator",
        [GlobalSecureAccessAdministrator] = "Global Secure Access Administrator",
        [IoTDeviceAdministrator] = "IoT Device Administrator",
    };

    public static string? KnownName(string id) => PrivilegedNames.GetValueOrDefault(id) ?? OtherNames.GetValueOrDefault(id);

    public static string TypeFromOData(string? odataType) => odataType?.ToLowerInvariant() switch
    {
        "#microsoft.graph.user" => "User",
        "#microsoft.graph.group" => "Group",
        "#microsoft.graph.serviceprincipal" => "ServicePrincipal",
        _ => "",
    };
}
