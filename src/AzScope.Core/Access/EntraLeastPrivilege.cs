using AzScope.Core.Model;

namespace AzScope.Core.Access;

/// <summary>One privileged role holder in the least-privilege review: what they hold, what they changed, and what would do.</summary>
public sealed record LeastPrivilegeRow(
    string PrincipalId, string Principal, string PrincipalKind, List<string> HeldRoleIds, string HeldRoles, bool Standing,
    PrincipalActivity Activity, List<string> NeededRoleIds, string NeededRoles, List<string> Unmapped, string Suggestion, string? Code, Severity? Risk, bool Read = true)
{
    public string RiskText => Risk?.ToString() ?? "";
    public int RiskRank => Risk is null ? -1 : (int)Risk;

    public string ActivityText => !Read ? "Not read yet" : Activity.Activities.Count == 0 ? "No directory changes"
        : string.Join(", ", Activity.Activities.Take(6).Select(a => $"{a.Activity} ({a.Count}{(Activity.Truncated ? "+" : "")})")) + (Activity.Activities.Count > 6 ? $" and {Activity.Activities.Count - 6} more" : "");
}

/// <summary>
/// A privileged Entra role someone holds: their own assignment, or one held by a group they are in
/// (<see cref="Member"/> is how the group read listed them; eligible when they can only activate the membership).
/// </summary>
public sealed record HeldRole(EntraAssignment Assignment, string? ViaGroupId, string? ViaGroup, GroupMember? Member)
{
    public bool EligibleMembership => Member?.Eligible == true;
    /// <summary>Held only after an activation: an eligible assignment, or an eligible group membership.</summary>
    public bool Eligible => Assignment.State == AssignmentState.Eligible || EligibleMembership;
    /// <summary>Held all the time, without activating anything.</summary>
    public bool Standing => Assignment.State == AssignmentState.Active && !Assignment.PimActivated && !EligibleMembership;
}

/// <summary>One role a person needs, and the changes from their audit log that need it.</summary>
public sealed record RoleEvidence(string RoleId, string RoleName, string Changes, int Count, DateTimeOffset? Last)
{
    public string LastText => Last is { } d ? $" (last {d.ToLocalTime():dd MMM yyyy})" : "";
    public string Text => $"{RoleName}: {Changes}{LastText}";
}

/// <summary>One change from a person's audit log and the role it needs: a row of the "why" grid.</summary>
public sealed record EvidenceLine(string Role, string Change, string Count, DateTimeOffset? Last)
{
    public string LastText => Last is { } d ? d.ToLocalTime().ToString("dd MMM yyyy", System.Globalization.CultureInfo.CurrentCulture) : "";
}

/// <summary>
/// Least privilege from the directory audit log: for each person holding a privileged Entra role, which built-in role
/// would cover the changes they actually made. The audit log only records changes, never reads, so every suggestion is
/// something to check with the person, not a verdict. The tool never changes a role.
/// </summary>
public static class EntraLeastPrivilege
{
    /// <summary>
    /// Reads that show up in the audit log, mapped one by one from Microsoft's documented permissions, because some reads
    /// need a role and some don't. <see cref="EntraRoles.NoAdminRole"/>: any member can do it. A read not listed here is
    /// shown as not mapped, never as the role its category would suggest (a read logged under DirectoryManagement is not
    /// a Global Administrator change).
    /// </summary>
    private static readonly Dictionary<string, string[]> Reads = new(StringComparer.OrdinalIgnoreCase)
    {
        // Microsoft Graph "Get organization": the User role (any member) can read the tenant's details.
        // https://learn.microsoft.com/graph/api/organization-get#permissions
        ["Get tenant details"] = [EntraRoles.NoAdminRole],
        // https://learn.microsoft.com/graph/api/identitycontainer-list-authenticationeventlisteners#permissions
        ["Get authenticationEventListeners"] = [EntraRoles.GlobalReader, EntraRoles.AuthenticationExtensibilityAdministrator, EntraRoles.ApplicationAdministrator],
        ["Get authenticationEventListener"] = [EntraRoles.GlobalReader, EntraRoles.AuthenticationExtensibilityAdministrator, EntraRoles.ApplicationAdministrator],
        // https://learn.microsoft.com/graph/api/authenticationflowspolicy-get#permissions
        ["Get authentication flows policy"] = [EntraRoles.SecurityReader, EntraRoles.GlobalReader, EntraRoles.ExternalIdUserFlowAdministrator, EntraRoles.ApplicationAdministrator, EntraRoles.SecurityAdministrator],
        // Devices: Cloud Device Administrator is the least privileged role that reads BitLocker keys (delegate-by-task).
        ["Read BitLocker key"] = [EntraRoles.CloudDeviceAdministrator, EntraRoles.HelpdeskAdministrator, EntraRoles.SecurityReader, EntraRoles.SecurityAdministrator],
        // Custom domain names: any member reads them; the cross-cloud verification code is part of managing a domain.
        ["Get cross-cloud verification code for domain"] = [EntraRoles.DomainNameAdministrator],
        // Static lists the External ID / B2C admin pages load for anyone signed in to them.
        ["Get supported cultures"] = [EntraRoles.NoAdminRole],
        ["Get supported page contracts"] = [EntraRoles.NoAdminRole],
        ["Get identity provider types"] = [EntraRoles.NoAdminRole],
        ["Get supported identity providers"] = [EntraRoles.NoAdminRole],
        ["Get available output claims"] = [EntraRoles.NoAdminRole],
        ["Get operation status for an async operation"] = [EntraRoles.NoAdminRole],
        ["Get operation status of an async operation"] = [EntraRoles.NoAdminRole],
        // B2C admins read these to pick a directory; Azure Reader (or the B2C tenant's own admin) can.
        ["Get list of tenants"] = [EntraRoles.NoAdminRole],
        ["Get B2C Tenants where the caller is an administrator"] = [EntraRoles.NoAdminRole],
        ["Get B2C Tenant where the caller is an administrator"] = [EntraRoles.NoAdminRole],
        ["Get tenant domains"] = [EntraRoles.NoAdminRole],
        ["Get custom domains"] = [EntraRoles.NoAdminRole],
        ["Get v1 and v2 applications"] = [EntraRoles.NoAdminRole],
        ["Get v1 applications"] = [EntraRoles.NoAdminRole],
        ["Get v2 application"] = [EntraRoles.NoAdminRole],
        ["Retrieve v2 application permissions grants"] = [EntraRoles.NoAdminRole],
        ["Retrieve v2 application service principals"] = [EntraRoles.NoAdminRole],
        // Azure resource reads of the B2C/CIAM tenant resource: Reader on it.
        ["Get resource properties of a tenant"] = [EntraRoles.AzureResourceRole],
        ["Get resources properties of a tenant"] = [EntraRoles.AzureResourceRole],
        // A person registering their own passkey.
        ["Get passkey creation options"] = [EntraRoles.NoAdminRole],
    };

    /// <summary>
    /// Changes mapped by name, whatever category they're logged under, from Microsoft's least privileged roles by task
    /// (https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-by-task) and the feature's docs.
    /// </summary>
    private static readonly Dictionary<string, string[]> Changes = new(StringComparer.OrdinalIgnoreCase)
    {
        // Application proxy: Application Administrator configures apps and connector groups.
        ["Add application SSL certificate"] = [EntraRoles.ApplicationAdministrator],
        ["Delete SSL binding"] = [EntraRoles.ApplicationAdministrator],
        ["Add connector Group"] = [EntraRoles.ApplicationAdministrator],
        ["Add a Connector to Connector Group"] = [EntraRoles.ApplicationAdministrator],
        ["Delete Connector Group"] = [EntraRoles.ApplicationAdministrator],
        ["Update Connector Group"] = [EntraRoles.ApplicationAdministrator],
        ["Register connector"] = [EntraRoles.ApplicationAdministrator],
        // ID Protection: Security Operator dismisses user risk and confirms safe or compromised.
        // https://learn.microsoft.com/entra/id-protection/overview-identity-protection#required-roles
        ["DismissRisk"] = [EntraRoles.SecurityOperator, EntraRoles.SecurityAdministrator],
        ["DismissUser"] = [EntraRoles.SecurityOperator, EntraRoles.SecurityAdministrator],
        ["ConfirmSafe"] = [EntraRoles.SecurityOperator, EntraRoles.SecurityAdministrator],
        ["ConfirmAccountSafe"] = [EntraRoles.SecurityOperator, EntraRoles.SecurityAdministrator],
        ["ConfirmCompromised"] = [EntraRoles.SecurityOperator, EntraRoles.SecurityAdministrator],
        ["ConfirmAccountCompromised"] = [EntraRoles.SecurityOperator, EntraRoles.SecurityAdministrator],
        ["confirmServicePrincipalCompromised"] = [EntraRoles.SecurityOperator, EntraRoles.SecurityAdministrator],
        ["DismissServicePrincipal"] = [EntraRoles.SecurityOperator, EntraRoles.SecurityAdministrator],
        // ID Protection policies and alert notifications: Security Administrator (delegate-by-task).
        ["Update IdentityProtectionPolicy"] = [EntraRoles.SecurityAdministrator],
        ["Update NotificationSettings"] = [EntraRoles.SecurityAdministrator],
        // Application proxy on/off: Application Administrator. Seamless SSO and pass-through authentication: Hybrid Identity Administrator.
        ["Enable application proxy"] = [EntraRoles.ApplicationAdministrator],
        ["Disable application proxy"] = [EntraRoles.ApplicationAdministrator],
        // Tenant properties (name, contacts, privacy statement): Billing Administrator (delegate-by-task, Tenants).
        ["Set Company Information"] = [EntraRoles.BillingAdministrator],
        ["Update company"] = [EntraRoles.BillingAdministrator],
        // Password writeback is SSPR's on-premises integration: Authentication Policy Administrator.
        ["Enable password writeback for directory"] = [EntraRoles.AuthenticationPolicyAdministrator],
        ["Disable password writeback for directory"] = [EntraRoles.AuthenticationPolicyAdministrator],
        // Default user role permissions and guest access (authorizationPolicy): Privileged Role Administrator.
        ["Update authorization policy"] = [EntraRoles.PrivilegedRoleAdministrator],
        // Elevate access to User Access Administrator at root scope: only a Global Administrator can.
        // https://learn.microsoft.com/azure/role-based-access-control/elevate-access-global-admin
        ["User has elevated their access to User Access Administrator for their Azure Resources"] = [EntraRoles.GlobalAdministrator],
        ["The role assignment of User Access Administrator has been removed from the user"] = [EntraRoles.GlobalAdministrator],
        // Things a person does for themselves, or approves as a designated approver (PIM requests): no admin role.
        ["POST UserAuthMethod.SecurityInfoRegistrationCallback"] = [EntraRoles.NoAdminRole],
        ["User confirmed unusual sign-in event as legitimate"] = [EntraRoles.NoAdminRole],
        ["User reported unusual sign-in event as not legitimate"] = [EntraRoles.NoAdminRole],
        ["User authorization for application access"] = [EntraRoles.NoAdminRole],
        ["Generate one time password"] = [EntraRoles.NoAdminRole],
        ["Verify one time password"] = [EntraRoles.NoAdminRole],
        ["Remediate user"] = [EntraRoles.NoAdminRole],
        ["ApprovalNotification_Create"] = [EntraRoles.NoAdminRole],
        ["Cancel request"] = [EntraRoles.NoAdminRole],
        ["Cancel request for role removal"] = [EntraRoles.NoAdminRole],
        ["Cancel request for role update"] = [EntraRoles.NoAdminRole],
        ["Process request"] = [EntraRoles.NoAdminRole],
        ["Process role removal request"] = [EntraRoles.NoAdminRole],
        ["Process role update request"] = [EntraRoles.NoAdminRole],
    };

    /// <summary>An activity that only reads: "Get tenant details", "List …", "Retrieve …".</summary>
    public static bool IsRead(string activity)
    {
        var a = activity.TrimStart();
        return a.StartsWith("Get ", StringComparison.OrdinalIgnoreCase) || a.StartsWith("List ", StringComparison.OrdinalIgnoreCase)
            || a.StartsWith("Retrieve ", StringComparison.OrdinalIgnoreCase) || a.StartsWith("Read ", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The narrowest built-in role that makes this kind of change, <see cref="EntraRoles.NoAdminRole"/> for a read any
    /// member can do, or null when it can't be told. For a person, <see cref="Resolve"/> picks among the roles that can.
    /// </summary>
    public static string? Needs(string category, string activity) => Candidates(category, activity).FirstOrDefault();

    /// <summary>
    /// Every built-in role that can make this kind of change, least privileged first, from Microsoft's "least privileged
    /// roles by task" (https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-by-task). Empty when
    /// it can't be told.
    /// </summary>
    public static IReadOnlyList<string> Candidates(string category, string activity)
    {
        bool Has(string s) => activity.Contains(s, StringComparison.OrdinalIgnoreCase);
        static IReadOnlyList<string> One(string? role) => role is null ? [] : [role];
        // A bulk job needs the role for its kind (read from its details), never Global Administrator just for being logged under DirectoryManagement.
        if (BulkJobs.IsJob(activity)) return One(BulkJobs.Needs(activity));
        // A read is mapped by its own name, whatever category it was logged under (Microsoft logs some reads under two).
        if (IsRead(activity))
        {
            if (Reads.TryGetValue(activity.Trim(), out var read)) return read;
            // A read of something only an Azure role can see (the B2C/CIAM directory resource) needs Azure Reader.
            var area = Topic(category, activity);
            if (area is [EntraRoles.AzureResourceRole]) return area;
            // External ID / B2C configuration: Global Reader reads all of it (delegate-by-task), else the role that manages it.
            return area.Count > 0 && ExternalIdTopic(activity) ? [EntraRoles.GlobalReader, .. area] : [];
        }
        if (Changes.TryGetValue(activity.Trim(), out var named)) return named;
        var topic = Topic(category, activity);
        if (topic.Count > 0) return topic;
        // Microsoft Entra Kerberos: Hybrid Identity Administrator.
        // https://learn.microsoft.com/entra/identity/devices/how-to-hybrid-join-using-microsoft-entra-kerberos#prerequisites
        if (category.Equals("KerberosDomain", StringComparison.OrdinalIgnoreCase) || Has("kerberos domain")) return [EntraRoles.HybridIdentityAdministrator];
        // Cross-tenant access partner settings: Security Administrator (Teams Administrator also can, but is not modelled).
        // https://learn.microsoft.com/graph/api/crosstenantaccesspolicyconfigurationpartner-update#permissions
        if (Has("cross-tenant access setting")) return [EntraRoles.SecurityAdministrator];
        // App provisioning: Cloud Application Administrator or Application Administrator update provisioning.
        if (activity.TrimStart().StartsWith("Update attribute mappings", StringComparison.OrdinalIgnoreCase))
            return [EntraRoles.CloudApplicationAdministrator, EntraRoles.ApplicationAdministrator];
        // PIM for Azure resources (logged under ResourceManagement) needs an Azure role on the resource, not an Entra role.
        if (category.Equals("ResourceManagement", StringComparison.OrdinalIgnoreCase) && Has("PIM")) return [EntraRoles.AzureResourceRole];
        if (Has("conditional access") || Has("named location")) return [EntraRoles.ConditionalAccessAdministrator, EntraRoles.SecurityAdministrator];
        if (Has("authentication method") || Has("strong authentication")) return [EntraRoles.AuthenticationAdministrator, EntraRoles.PrivilegedAuthenticationAdministrator];
        if (category.Equals("UserManagement", StringComparison.OrdinalIgnoreCase) && (Has("reset password") || Has("reset user password")))
            return [EntraRoles.HelpdeskAdministrator, EntraRoles.UserAdministrator, EntraRoles.PrivilegedAuthenticationAdministrator];
        return category.ToLowerInvariant() switch
        {
            "groupmanagement" => [EntraRoles.GroupsAdministrator, EntraRoles.UserAdministrator],
            "usermanagement" => [EntraRoles.UserAdministrator],
            "applicationmanagement" => [EntraRoles.ApplicationAdministrator],
            "rolemanagement" or "administrativeunit" => [EntraRoles.PrivilegedRoleAdministrator],
            "policy" => [EntraRoles.SecurityAdministrator],
            "device" or "devicemanagement" => [EntraRoles.CloudDeviceAdministrator],
            "entitlementmanagement" => [EntraRoles.IdentityGovernanceAdministrator],
            // DirectoryManagement holds tenant-wide changes of many kinds: each is mapped by name above, never Global
            // Administrator just for its category. What's left is shown as not mapped.
            _ => [],
        };
    }

    private static bool ExternalIdTopic(string activity)
    {
        bool Has(string s) => activity.Contains(s, StringComparison.OrdinalIgnoreCase);
        return Has("custom policy") || Has("custom policies") || Has("policy key") || Has("user flow") || Has("user attribute") || Has("identity provider")
            || Has("API connector") || Has("localized resource") || Has("authenticationEvents") || Has("CustomExtension") || Has("customAuthenticationExtension")
            || Has("age gating") || Has("authenticationEventListener");
    }

    /// <summary>
    /// Roles by feature, for activities whose names say which feature they touch. Each is the least privileged role from
    /// Microsoft's "least privileged roles by task" (https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-by-task)
    /// or the permissions reference (https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference),
    /// least privileged first. Empty when the name doesn't say.
    /// </summary>
    private static IReadOnlyList<string> Topic(string category, string activity)
    {
        bool Has(string s) => activity.Contains(s, StringComparison.OrdinalIgnoreCase);
        bool Cat(string c) => category.Replace(" ", "").Equals(c, StringComparison.OrdinalIgnoreCase);
        var a = activity.Trim();

        // External ID / Azure AD B2C (delegate-by-task, External Identities): each part of the configuration has its own role.
        if (Has("B2C directory") || Has("CIAM directory") || Has("Guest Usages") || Has("B2C Tenant") || Has("move resources") || Has("resource name is available")
            || Has("subscription status") || Has("Microsoft.AzureActiveDirectory resource provider") || Has("B2C directory tenant"))
            return [EntraRoles.AzureResourceRole]; // the B2C/CIAM tenant is an Azure resource: Contributor on its resource group
        if (Has("policy key") || a.Equals("Generate key", StringComparison.OrdinalIgnoreCase)) return [EntraRoles.B2CIefKeysetAdministrator];
        if (Has("custom policy") || Has("custom policies") || Has("starter pack")) return [EntraRoles.B2CIefPolicyAdministrator];
        if (Has("user attribute")) return [EntraRoles.ExternalIdUserFlowAttributeAdministrator];
        if (Has("identity provider")) return [EntraRoles.ExternalIdentityProviderAdministrator];
        // Graph: authenticationEventsFlow and authenticationFlowsPolicy changes need External ID User Flow Administrator.
        // https://learn.microsoft.com/graph/api/authenticationflowspolicy-update#permissions
        if (Has("user flow") || Has("API connector") || Has("localized resource") || Has("authenticationEventsFlow") || Has("authentication flows policy") || Has("authenticationEventsPolicy"))
            return [EntraRoles.ExternalIdUserFlowAdministrator];
        // Custom authentication extensions and event listeners (delegate-by-task, Enterprise applications).
        if (Has("authenticationEventListener") || Has("customAuthenticationExtension") || Has("CustomExtension"))
            return [EntraRoles.AuthenticationExtensibilityAdministrator, EntraRoles.ApplicationAdministrator];
        if (Has("v2 application") || Has("application permission")) return [EntraRoles.CloudApplicationAdministrator, EntraRoles.ApplicationAdministrator];

        // PIM for Azure resources (logged under ResourceManagement): an Azure role on the resource (Owner or User Access Administrator).
        // The same names under RoleManagement or GroupManagement are PIM for Entra roles or groups, mapped by their category.
        if (Cat("ResourceManagement") && (Has("role assignment") || Has("member from role") || a.Equals("Resource updated", StringComparison.OrdinalIgnoreCase)))
            return [EntraRoles.AzureResourceRole];

        // Deleting the tenant: only a Global Administrator can.
        // https://learn.microsoft.com/entra/identity/users/directory-delete-howto
        if (Cat("DirectoryManagement") && (Has("Directory deleted") || Has("Directory scheduled for deletion"))) return [EntraRoles.GlobalAdministrator];

        // Verified ID configuration: Authentication Policy Administrator holds microsoft.directory/verifiableCredentials/configuration.
        if (Cat("ResourceManagement") && (Has("authority") || Has("contract") || Has("issuance policy") || Has("Revoke credential") || Has("signing key")
            || Has("linked domains") || Has("Tenant onboarding") || Has("Tenant opt-out") || Has("MyAccount settings") || Has("authorization policy")))
            return [EntraRoles.AuthenticationPolicyAdministrator];
        // Verified ID requests are the person's own (issuance, presentation, Face Check, account recovery).
        if (Cat("RequestManagement") || Has("Verifiable Credential")) return [EntraRoles.NoAdminRole];

        // App provisioning: configuration is Cloud Application Administrator; engine events are the provisioning service itself.
        if (Cat("ProvisioningManagement"))
            return Has("provisioning configuration") || Has("provisioning setting") || Has("attribute mappings")
                ? [EntraRoles.CloudApplicationAdministrator, EntraRoles.ApplicationAdministrator] : [EntraRoles.NoAdminRole];

        // Connect, staged rollout, seamless SSO, pass-through authentication: Hybrid Identity Administrator.
        if (Has("Desktop Sso") || Has("passthrough authentication") || Has("DirSync") || Has("accidental deletion") || Has("feature rollout") || Has("rollout policy"))
            return [EntraRoles.HybridIdentityAdministrator];
        // Custom domain names: Domain Name Administrator (domains/allProperties/allTasks); federation also Hybrid Identity Administrator.
        if (Has("federation settings") || Has("domain authentication")) return [EntraRoles.DomainNameAdministrator, EntraRoles.HybridIdentityAdministrator];
        if (Cat("DirectoryManagement") && !Has("sharedEmailDomain") && !Has("kerberos") && (a.EndsWith(" domain", StringComparison.OrdinalIgnoreCase) || a.EndsWith(" Domain", StringComparison.Ordinal)
            || Has("domain to root domain") || Has("verified domain") || Has("unverified domain")))
            return [EntraRoles.DomainNameAdministrator];

        // Company branding: Organizational Branding Administrator.
        if (Cat("CompanyBranding") || Cat("CompanyBrandingLocale") || Has("Branding Theme")) return [EntraRoles.OrganizationalBrandingAdministrator];
        // MFA Server settings (blocked and bypassed users, caching, greetings, providers): Authentication Policy Administrator.
        if (a.StartsWith("POST Tenant.", StringComparison.OrdinalIgnoreCase) || a.StartsWith("DELETE Tenant.", StringComparison.OrdinalIgnoreCase)
            || a.StartsWith("PATCH Tenant.", StringComparison.OrdinalIgnoreCase) || a.StartsWith("POST Subscription.", StringComparison.OrdinalIgnoreCase)
            || a.StartsWith("DELETE Subscription.", StringComparison.OrdinalIgnoreCase) || a.StartsWith("POST SoundFile.", StringComparison.OrdinalIgnoreCase))
            return [EntraRoles.AuthenticationPolicyAdministrator];
        // Identity recommendations: Authentication Policy Administrator first, then the other roles that can update them.
        if (Has("recommendation"))
            return [EntraRoles.AuthenticationPolicyAdministrator, EntraRoles.ApplicationAdministrator, EntraRoles.AuthenticationAdministrator,
                EntraRoles.CloudApplicationAdministrator, EntraRoles.ConditionalAccessAdministrator, EntraRoles.HybridIdentityAdministrator,
                EntraRoles.IdentityGovernanceAdministrator, EntraRoles.SecurityAdministrator];
        // Access review programs: Identity Governance Administrator, or User Administrator.
        if (Cat("DirectoryManagement") && Has("program")) return [EntraRoles.IdentityGovernanceAdministrator, EntraRoles.UserAdministrator];
        // Terms of use: Conditional Access Administrator, or Security Administrator.
        if (Cat("Agreement")) return [EntraRoles.ConditionalAccessAdministrator, EntraRoles.SecurityAdministrator];
        // Certificate-based authentication: the PKI-based trust store is Privileged Authentication Administrator; the classic store needs Global Administrator.
        // https://learn.microsoft.com/entra/identity/authentication/how-to-certificate-based-authentication#step-1-configure-the-cas-with-a-pki-based-trust-store
        if (Cat("PublicKeyInfrastructure") || Cat("CertificateAuthorityEntity")) return [EntraRoles.PrivilegedAuthenticationAdministrator];
        if (Cat("CertBasedConfiguration") || Cat("CertificateBasedAuthConfiguration")) return [EntraRoles.GlobalAdministrator];
        // Contacts: User Administrator holds contacts/create, update and delete.
        if (Cat("Contact")) return [EntraRoles.UserAdministrator];
        // Cross-tenant access, identity sync and multitenant organizations: Security Administrator (Teams Administrator also, not modelled).
        // https://learn.microsoft.com/graph/api/crosstenantaccesspolicyconfigurationpartner-update#permissions
        if (Has("cross-tenant") || Has("MultiTenantOrg") || Has("multi tenant org")) return [EntraRoles.SecurityAdministrator];
        // Consent policies: Privileged Role Administrator holds permissionGrantPolicies.
        if (Cat("PermissionGrantPolicy")) return [EntraRoles.PrivilegedRoleAdministrator];
        // IoT device templates: IoT Device Administrator, or Cloud Device Administrator.
        if (Cat("DeviceTemplate")) return [EntraRoles.IoTDeviceAdministrator, EntraRoles.CloudDeviceAdministrator];
        // Lifecycle workflows (custom task extensions also need Logic App Contributor on the Azure side).
        if (Cat("WorkflowManagement") || Cat("TaskManagement") || Has("custom task extension")) return [EntraRoles.LifecycleWorkflowsAdministrator];
        // Global Secure Access: Global Secure Access Administrator, or Security Administrator.
        if (Has("Filtering Policy") || Has("Filtering Profile") || Has("Forwarding") || Has("Remote Network") || Has("Security Provider")
            || Has("Private Access Policy") || Has("Adaptive Access Policy") || Has("Enriched Audit Logs") || Has("boarding Process"))
            return [EntraRoles.GlobalSecureAccessAdministrator, EntraRoles.SecurityAdministrator];
        return [];
    }

    /// <summary>
    /// The role each of a person's activities needs (null: not mapped). When several roles can do an activity, this
    /// precedence applies: 1) a role that another of their activities already needs, so one role covers both;
    /// 2) otherwise the least privileged role that can do it.
    /// </summary>
    public static List<(ActivityCount Activity, string? Role)> Resolve(IEnumerable<ActivityCount> activities)
    {
        var list = Merged(activities);
        var options = list.Select(a => Candidates(a.Category, a.Activity)).ToList();
        // Roles some activity can only get from one role: those are needed whatever else is chosen.
        var needed = options.Where(o => o.Count == 1).Select(o => o[0]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        // Multi-role activities in a stable order; a choice made for one can cover a later one.
        var result = new string?[list.Count];
        for (var i = 0; i < list.Count; i++)
            if (options[i].Count <= 1) result[i] = options[i].FirstOrDefault();
        for (var i = 0; i < list.Count; i++)
        {
            if (options[i].Count <= 1) continue;
            var pick = options[i].FirstOrDefault(needed.Contains) ?? options[i][0];
            result[i] = pick;
            needed.Add(pick);
        }
        return list.Select((a, i) => (a, result[i])).ToList();
    }

    /// <summary>
    /// The same activity logged under more than one category ("Get tenant details" is logged under both Directory
    /// Management and Authorization) as one entry, when the categories don't lead to different roles. The category kept
    /// is one that maps to a role, so the merged entry maps the way the mapped one did.
    /// </summary>
    public static List<ActivityCount> Merged(IEnumerable<ActivityCount> activities) =>
        activities.GroupBy(x => x.Activity.Trim(), StringComparer.OrdinalIgnoreCase).SelectMany(g =>
        {
            var items = g.ToList();
            if (items.Count == 1) return items.AsEnumerable();
            var roles = items.Select(x => Needs(x.Category, x.Activity)).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (roles > 1) return items.AsEnumerable();
            var keep = items.FirstOrDefault(x => Needs(x.Category, x.Activity) is not null) ?? items[0];
            return new[] { new ActivityCount { Category = keep.Category, Activity = items[0].Activity, Count = items.Sum(x => x.Count), Last = items.Max(x => x.Last) } };
        }).OrderByDescending(c => c.Count).ThenBy(c => c.Activity, StringComparer.Ordinal).ToList();

    /// <summary>
    /// Everyone who holds a privileged Entra role, by principal id: the role holders themselves, and the enabled users
    /// inside (or PIM-eligible for) a group that holds one, once the group's members were read. A disabled account can't
    /// sign in, so it isn't counted.
    /// </summary>
    public static Dictionary<string, List<HeldRole>> PrivilegedHolders(AccessReport r, EntraReport e) => Holders(r, e, e.IsPrivileged);

    /// <summary>The same for every Entra role that <paramref name="include"/> (given the role definition id) accepts.</summary>
    public static Dictionary<string, List<HeldRole>> Holders(AccessReport r, EntraReport e, Func<string, bool> include)
    {
        var map = new Dictionary<string, List<HeldRole>>(StringComparer.OrdinalIgnoreCase);
        void Add(string id, HeldRole h) { if (!map.TryGetValue(id, out var list)) map[id] = list = []; list.Add(h); }
        foreach (var a in e.Assignments.Where(a => include(a.RoleDefinitionId)))
        {
            Add(a.PrincipalId, new HeldRole(a, null, null, null));
            if (EntraAnalyzer.KindOf(r, a) != PrincipalKind.Group || !r.MembersRead(a.PrincipalId) || r.Principal(a.PrincipalId) is { Found: false }) continue;
            var group = EntraAnalyzer.Label(r, a);
            foreach (var m in AccessAnalyzer.ActiveMembers(r, a.PrincipalId).Where(m => m.Kind == PrincipalKind.User))
                Add(m.Id, new HeldRole(a, a.PrincipalId, group, m));
        }
        return map;
    }

    /// <summary>
    /// One row per privileged user whose audit log was read. With <paramref name="includeUnread"/> (the app, which reads a
    /// person's log when they're selected), privileged users not read yet get a row too, with no suggestion.
    /// </summary>
    public static List<LeastPrivilegeRow> Review(AccessReport r, bool includeUnread = false)
    {
        if (r.Entra is not { RolesRead: true } e) return [];
        if (e.AuditRead != true && !(includeUnread && e.AuditRead is null)) return [];
        var rows = new List<LeastPrivilegeRow>();
        var defaultDays = e.AuditLooksShort() ? 7 : e.AuditDays > 0 ? e.AuditDays : EntraDiscovery.DefaultAuditDays;
        // Emergency (break-glass) accounts: excluded from the admin MFA policy. Unused is what they should be.
        var breakGlass = EntraAnalyzer.MfaPolicies(e, EntraRoles.GlobalAdministrator).SelectMany(x => x.ExcludeUsers).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var read = e.Activity.GroupBy(a => a.PrincipalId, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Last(), StringComparer.OrdinalIgnoreCase);
        var holders = PrivilegedHolders(r, e);
        var ids = includeUnread
            ? holders.Keys.Concat(read.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
            : read.Keys.ToList();
        foreach (var id in ids)
        {
            var wasRead = read.TryGetValue(id, out var activity);
            activity ??= new PrincipalActivity { PrincipalId = id };
            var days = wasRead ? e.DaysFor(activity) : defaultDays;
            if (!holders.TryGetValue(activity.PrincipalId, out var heldVia) || heldVia.Count == 0) continue;
            var held = heldVia.Select(h => h.Assignment).ToList();
            var direct = heldVia.FirstOrDefault(h => h.ViaGroupId is null)?.Assignment;
            var first = direct ?? held[0];
            var p = r.Principal(activity.PrincipalId);
            string who, kindLabel;
            if (direct is not null)
            {
                if (p is { Found: false }) continue;
                var kind = EntraAnalyzer.KindOf(r, direct);
                if (kind is PrincipalKind.Group or PrincipalKind.ServicePrincipal or PrincipalKind.ManagedIdentity) continue;   // the log filter is for users
                if (kind == PrincipalKind.Unknown && wasRead && activity.Changes == 0 && heldVia.All(h => h.ViaGroupId is null)) continue;   // directory not read: it may be a group
                who = AccessAnalyzer.Label(p, direct.PrincipalHint, activity.PrincipalId);
                kindLabel = EntraAnalyzer.KindLabel(r, direct);
            }
            else
            {
                // Only through a group: they're named as the group read listed them.
                var m = heldVia.First(h => h.Member is not null).Member!;
                who = AccessAnalyzer.Label(p ?? new DirectoryPrincipal { Id = m.Id, DisplayName = m.DisplayName, UserPrincipalName = m.UserPrincipalName }, null, activity.PrincipalId);
                kindLabel = m.Guest ? "Guest user" : "User";
            }

            string Template(EntraAssignment a) => e.Role(a.RoleDefinitionId)?.TemplateId is { Length: > 0 } t ? t : a.RoleDefinitionId;
            var heldIds = held.Select(Template).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var standing = heldVia.Any(h => h.Standing);
            var needed = new List<string>();
            var unmapped = new List<string>();
            var reads = new List<string>();   // what needs no Entra admin role: reads any member can do, PIM for Azure resources
            foreach (var (a, needs) in Resolve(activity.Activities))
                if (needs is not { } role) unmapped.Add(a.Activity);
                else if (EntraRoles.IsNotEntraRole(role)) reads.Add(a.Activity);
                else if (!needed.Contains(role, StringComparer.OrdinalIgnoreCase)) needed.Add(role);

            // Every role they hold counts, active or PIM-eligible, their own or through a group; a role held only as eligible
            // or only through a group says so.
            var activeIds = heldVia.Where(h => !h.Eligible).Select(h => Template(h.Assignment)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var ownIds = heldVia.Where(h => h.ViaGroupId is null).Select(h => Template(h.Assignment)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            List<string> ViaGroups(string roleId) => heldVia.Where(h => h.ViaGroup is not null && Template(h.Assignment).Equals(roleId, StringComparison.OrdinalIgnoreCase))
                .Select(h => h.ViaGroup!).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
            string HeldName(string roleId)
            {
                var notes = new List<string>();
                if (!activeIds.Contains(roleId)) notes.Add("eligible");
                if (!ownIds.Contains(roleId) && ViaGroups(roleId) is { Count: > 0 } via) notes.Add($"via {string.Join(", ", via)}");
                return notes.Count == 0 ? e.RoleName(roleId) : $"{e.RoleName(roleId)} ({string.Join(", ", notes)})";
            }
            var heldText = string.Join(", ", heldIds.Select(HeldName));
            // A role that comes only from a group is changed through the group, not on the person.
            string GroupNote(IEnumerable<string> roleIds)
            {
                var via = roleIds.Where(rid => !ownIds.Contains(rid)).SelectMany(ViaGroups).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
                return via.Count == 0 ? "" : $" They hold it through {string.Join(", ", via)}, so the change is to their membership{(heldVia.Any(h => h.EligibleMembership) ? " or PIM for Groups eligibility" : "")} (or the group's role), not a role of their own.";
            }
            var neededText = string.Join(", ", needed.Select(e.RoleName));
            var global = heldIds.Contains(EntraRoles.GlobalAdministrator, StringComparer.OrdinalIgnoreCase);
            var takeover = heldIds.Any(EntraRoles.TenantTakeover.Contains);
            string suggestion; string? code = null; Severity? risk = null;

            if (!wasRead)
            {
                rows.Add(new LeastPrivilegeRow(activity.PrincipalId, who, kindLabel, heldIds, heldText, standing, activity, [], "", [],
                    "Select them to read what they changed from the directory audit log.", null, null, Read: false));
                continue;
            }
            if (activity.Truncated)
            {
                // A partial read is a lower bound: the pages not read may hold changes that need another role, so it can't
                // say a role went unused or that a smaller one covers everything. The evidence read so far stays visible.
                var why = activity.Stopped is { Length: > 0 } s ? $" {s}" : "";
                suggestion = (activity.Changes == 0
                        ? $"No directory changes in the {activity.Entries:N0} entries read, but the log wasn't read to the end of the {days} days."
                        : $"The log wasn't read to the end of the {days} days, so these changes are a lower bound.")
                    + why + " No smaller role is suggested until it is read in full.";
                rows.Add(new LeastPrivilegeRow(activity.PrincipalId, who, kindLabel, heldIds, heldText, standing, activity, needed, neededText, unmapped, suggestion, null, null));
                continue;
            }
            if (activity.Changes == 0 && standing && breakGlass.Contains(activity.PrincipalId))
                suggestion = $"No directory changes in {days} days. It is excluded from the admin MFA policy, so it looks like an emergency (break-glass) account, which should stay unused.";
            else if (activity.Changes == 0)
            {
                suggestion = standing
                    ? $"No directory changes in {days} days. If they only need to look, Global Reader is enough; otherwise make the role PIM-eligible or remove it."
                    : $"No directory changes in {days} days, while eligible. Check the eligibility is still needed.";
                if (standing) { code = "LP-UNUSED"; risk = takeover ? Severity.Medium : Severity.Low; }
                suggestion += GroupNote(heldIds);
            }
            else if (needed.Count == 0 && unmapped.Count == 0)
            {
                // Only what needs no Entra admin role, such as "Get tenant details" or PIM for Azure resources.
                var what = string.Join(", ", reads.Take(3));
                suggestion = standing
                    ? $"In {days} days nothing they did ({what}) needed an Entra admin role. If they only need to look, Global Reader is enough; otherwise make the role PIM-eligible or remove it."
                    : $"In {days} days nothing they did ({what}) needed an Entra admin role, while eligible. Check the eligibility is still needed.";
                if (standing) { code = "LP-UNUSED"; risk = takeover ? Severity.Medium : Severity.Low; }
                suggestion += GroupNote(heldIds);
            }
            else if (unmapped.Count > 0)
                suggestion = $"Some changes ({string.Join(", ", unmapped.Take(3))}) don't map to one role, so no smaller role is suggested.";
            else if (needed.Contains(EntraRoles.GlobalAdministrator, StringComparer.OrdinalIgnoreCase))
                suggestion = "They changed tenant-wide directory settings, which needs Global Administrator.";
            else
            {
                var unused = heldIds.Where(h => !needed.Contains(h, StringComparer.OrdinalIgnoreCase)).ToList();
                if (unused.Count == 0) suggestion = "The roles they hold match the changes they made.";
                else
                {
                    var missing = needed.Where(n => !heldIds.Contains(n, StringComparer.OrdinalIgnoreCase)).ToList();
                    suggestion = missing.Count > 0 || global
                        ? $"{neededText} would cover every change they made in {days} days, instead of {string.Join(", ", unused.Select(e.RoleName))}."
                        : $"{string.Join(", ", unused.Select(e.RoleName))} wasn't used in {days} days: {neededText} covers every change they made.";
                    suggestion += GroupNote(unused);
                    code = "LP-REDUCE";
                    risk = takeover ? Severity.Medium : Severity.Low;
                }
            }
            rows.Add(new LeastPrivilegeRow(activity.PrincipalId, who, kindLabel, heldIds, heldText, standing, activity, needed, neededText, unmapped, suggestion, code, risk));
        }
        return rows.OrderByDescending(x => x.RiskRank).ThenByDescending(x => x.Read).ThenByDescending(x => x.HeldRoleIds.Count(EntraRoles.TenantTakeover.Contains)).ThenBy(x => x.Principal, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// Why each role is needed: per role, the changes from their audit log that need it, most frequent first, with how
    /// often and when last. "User Administrator: Update user ×12, Reset user password ×3 (last 28 Nov 2026)". Changes
    /// that no single role covers come last as "Not mapped to one role".
    /// </summary>
    public static List<RoleEvidence> Evidence(EntraReport e, PrincipalActivity a)
    {
        var plus = a.Truncated ? "+" : "";
        return Resolve(a.Activities)
            .GroupBy(x => x.Role ?? "", x => x.Activity, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => Rank(g.Key)).ThenByDescending(g => g.Sum(x => x.Count))
            .Select(g =>
            {
                var last = g.Max(x => x.Last);
                var changes = string.Join(", ", g.OrderByDescending(x => x.Count).Select(x => $"{x.Activity} ×{x.Count}{plus}"));
                return new RoleEvidence(g.Key, g.Key.Length == 0 ? "Not mapped to one role" : e.RoleName(g.Key), changes, g.Sum(x => x.Count), last);
            }).ToList();
    }

    /// <summary>Roles first, then reads that need no admin role, then what no single role covers.</summary>
    private static int Rank(string role) => role.Length == 0 ? 2 : EntraRoles.IsNotEntraRole(role) ? 1 : 0;

    /// <summary>
    /// The same evidence one change per row, for a grid: grouped by the role it needs (the role needed most first, the
    /// changes no single role covers last), most frequent change first within each role.
    /// </summary>
    public static List<EvidenceLine> EvidenceLines(EntraReport e, PrincipalActivity a)
    {
        var plus = a.Truncated ? "+" : "";
        return Resolve(a.Activities)
            .GroupBy(x => x.Role ?? "", x => x.Activity, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => Rank(g.Key)).ThenByDescending(g => g.Sum(x => x.Count))
            .SelectMany(g =>
            {
                var role = g.Key.Length == 0 ? "Not mapped to one role" : e.RoleName(g.Key);
                return g.OrderByDescending(x => x.Count).Select(x => new EvidenceLine(role, x.Activity, $"{x.Count}{plus}", x.Last));
            }).ToList();
    }

    /// <summary>All of a person's evidence in one line per role, for the grid, the detail panel and CSV.</summary>
    public static string EvidenceText(EntraReport e, PrincipalActivity a, string separator = "; ") =>
        string.Join(separator, Evidence(e, a).Select(x => x.Text));

    public static List<Finding> Analyze(AccessReport r)
    {
        var list = new List<Finding>();
        if (r.Entra is not { } e) return list;
        foreach (var x in Review(r).Where(x => x.Code is not null))
        {
            var what = x.Activity.Changes == 0 ? "made no directory changes"
                : $"only made these directory changes: {string.Join(", ", x.Activity.Activities.Select(a => $"{a.Activity} ({a.Count}{(x.Activity.Truncated ? "+" : "")})"))}";
            list.Add(new Finding
            {
                Code = x.Code!, Severity = x.Risk ?? Severity.Low, Inferred = true, ResourceId = $"entra-lp/{x.PrincipalId}",
                Title = x.Code == "LP-UNUSED" ? $"{x.Principal} hasn't used {x.HeldRoles}" : $"{x.Principal} could use {x.NeededRoles}",
                Detail = $"{x.Principal} holds {x.HeldRoles}{(x.Standing ? " permanently" : "")} and in {e.WindowTextFor(x.Activity)} {what}. {x.Suggestion} " +
                         "The audit log records changes, not reads, so check with them before changing the role (AzScope only reports).",
            });
        }
        return list;
    }
}

