# Access: Azure RBAC, Entra roles and Conditional Access

Identity is a separate section with its own scan and its own file. It reads who holds which Azure role and which Entra role, and where, using your own sign-in (the one the network scan uses). It needs no app registration. Run it from the Identity section ("Scan access"), with `azs identity scan`, or offline with its own script.

An identity scan is saved as `name.identity.json`, apart from the network snapshot, and is opened, saved and compared on its own. A network snapshot never holds identity data. The identity file holds names and sign-in names of role holders and the people Conditional Access names. From the authentication methods report it keeps only admins, privileged role holders and members without MFA, and counts everyone else. Keep it as safe as the snapshot. Snapshots saved before the split that still carry access data open as both: the network half and the identity half.

What it reads, with GET only:
- Role assignments at, above and below each subscription: the tenant root, management groups, the subscription, resource groups and resources.
- Every resource group and resource in each subscription (id, name, type and location only), so the By resource tab shows each one's effective access: what is assigned there and what it inherits from its resource group, subscription, management groups and the tenant root. Child resources with their own assignments (a blob container, say) appear under their resource. Deny assignments (`denyAssignments`, made by managed applications, deployment stacks and Blueprints) are read and shown on each scope they apply to, so access that one of them blocks isn't taken at face value. Role assignment conditions are listed in the CSV exports but not evaluated. `azs identity scan --no-resources` and the script's `-SkipResources` leave the listing out: on very large subscriptions the listing makes the identity file noticeably bigger, so use them there if you don't need the By resource tab.
- Role definitions, built-in and custom.
- PIM eligible assignments, and which active ones are PIM activations. PIM needs Microsoft Entra ID P2. Without it, the tab says so and carries on.
- Principal names from Microsoft Graph (`users`, `groups` and `servicePrincipals`, filtered by id): guest or member, enabled or disabled, and whether a service principal is a managed identity. If your sign-in can't read the directory, principals show by id and nobody is flagged as deleted.

- Entra ID roles for the tenant (`/v1.0/roleManagement/directory/...`): definitions, active assignments, and PIM eligible and activated ones. PIM for Entra roles needs Entra ID P2.
- Each Entra role's PIM settings (`/v1.0/policies/roleManagementPolicyAssignments`): MFA or an authentication context on activation, approval, justification, how long an activation lasts, and whether permanent assignments are allowed.
- Conditional Access policies (`/v1.0/identity/conditionalAccess/policies`, needs Entra ID P1) and whether security defaults are on.
- Tenant settings (`/v1.0/policies/authorizationPolicy`): whether users can consent to apps (`ENTRA-USER-CONSENT`: Medium for the legacy any-app setting, Low for a custom policy; Microsoft's low-impact and recommended policies aren't flagged), who can invite guests (`ENTRA-GUEST-INVITE`), what guests can see (`ENTRA-GUEST-ACCESS`) and whether any user can register apps (`ENTRA-USERS-CREATE-APPS`).
- The people inside each group that holds a role, Azure RBAC or Entra (`GET /groups/{id}/transitiveMembers` with `$select`, so nested groups are flattened), for up to 500 groups a scan, read four at a time so a large tenant stays within Microsoft Graph's throttling (a 429 waits for Retry-After) and the window stays responsive. Groups that hold an Entra role are read first, so if there are more than 500, only groups with Azure roles alone are left out, and a note says how many. Select a group in any identity list to see its members in the details panel: who is in it now, who can activate a membership through PIM for Groups (and until when, and through which group), and who is disabled. A group's row shows how many members it has, Global Administrator is counted by the people it reaches, and guests or apps that get a privileged role through a group are flagged. Disabled accounts are listed but don't count as holders or raise findings, since they can't sign in. If the members can't be read, the group shows as the group only and a note says why.
- PIM for Groups: who is eligible to activate a membership of those groups (`GET /identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?$filter=groupId eq '…'`, memberships only, not ownership). Eligible people count as holding what the group holds, as an eligible Entra role does; an eligible group counts everyone inside it. The Azure CLI's Graph token can't carry PrivilegedEligibilitySchedule.Read.AzureADGroup, so, as for eligible Entra roles, AzScope uses Microsoft Graph Command Line Tools only where the tenant has already consented to that read permission for it (no consent prompt, never ReadWrite); otherwise a note says eligible members weren't counted. Reading them needs Global Reader (or Privileged Role Administrator) for role-assignable groups, and Entra ID P2 or Entra ID Governance.
- Apps holding high-risk Microsoft Graph application permissions (`appRoleAssignedTo` on the Microsoft Graph service principal), such as RoleManagement.ReadWrite.Directory or Mail.ReadWrite, and who owns each one, as the enterprise app or the app registration (`ENTRA-APP-PRIVILEGED`; High when the permission leads straight to Global Administrator). Only owner lists are read, with `$select`: never an app's credentials or key metadata; the read-only guard refuses any path or query that names them. An app with no owners says whether it is registered in another tenant or its owners weren't read. The read-only guard allows app registrations only as a `$select` lookup and an owner list.
- Least privilege: 30 days of the directory audit log (`/v1.0/auditLogs/directoryAudits`, filtered to changes each Entra role holder made; needs AuditLog.Read.All and Reports Reader, Security Reader or Global Reader). Each change is matched to the narrowest built-in role that makes it, so a Global Administrator who only ever changes group memberships is shown as covered by Groups Administrator. Bulk jobs from the Entra admin center are named by the kind of job, read from the entry's details (bulk create, invite, delete or restore users: User Administrator; group member import or removal: Groups Administrator; hardware OATH token upload: Global Administrator), and bulk downloads and exports aren't counted, since they only read. A bulk job whose kind isn't recorded shows as not mapped, not as Global Administrator. In the details panel, the changes behind each role are a grid. Self-service changes and PIM activations aren't counted. People who hold a privileged Entra role through a group (as members, or PIM for Groups eligible) are in the review too: their role shows as "via" the group, and a suggestion for them says the change is to their membership or eligibility, not a role of their own. The CLI and offline script read their audit log after the role holders', within the same 100-person limit. The audit log records changes, never reads, so every suggestion is something to check with the person.

Each part says when it couldn't be read: a missing directory role (Global Reader or Security Reader covers all of it), permission or licence is a note in the warning strip, and the rest is still shown. The Resource access page has Findings, By resource, All assignments and PIM for resources; the Entra page has its own tabs for roles, PIM, Conditional Access, authentication methods and users.

Graph requests go through their own allow-list. Only GETs of directory reads are allowed, and no credential, key or authentication-method paths.

Findings, riskiest first:

| Code | What |
| --- | --- |
| `ACC-HIGH-SCOPE` | Owner, User Access Administrator, RBAC Administrator or Contributor at the tenant root or a management group |
| `ACC-STANDING-OWNER` | A permanent (not PIM) role that can grant access, on a subscription |
| `ACC-GUEST-PRIV` | A guest holding a privileged role |
| `ACC-GROUP-GUEST` | A guest inside a group (nested groups included) that holds a privileged role |
| `ACC-SP-GRANT` | A service principal or managed identity that can grant access at subscription level or above |
| `ACC-ORPHANED` | An assignment to a principal that no longer exists |
| `ACC-DISABLED` | A disabled account that still holds a role |
| `ACC-MANY-OWNERS` / `ACC-ONE-OWNER` | More than three owners on a subscription, or only one |
| `ACC-CUSTOM-WILDCARD` / `ACC-CUSTOM-GRANTS` / `ACC-CUSTOM-BROAD` | Custom roles with `*`, that can write role assignments, or with `*/write`-style actions |
| `ENTRA-STANDING-PRIV` | A permanent (not PIM) privileged Entra role. Accounts excluded from the admin MFA policy are called out as likely break-glass accounts |
| `ENTRA-GUEST-PRIV` / `ENTRA-SP-PRIV` | A guest, or a service principal, holding a privileged Entra role |
| `ENTRA-GROUP-GUEST` / `ENTRA-GROUP-SP` | A guest, or a service principal, inside a group that holds a privileged Entra role |
| `ENTRA-DISABLED` / `ENTRA-ORPHANED` | A disabled or deleted principal that still holds an Entra role |
| `ENTRA-GA-COUNT` / `ENTRA-GA-ONE` | More than five Global Administrators, or only one |
| `PIM-NO-MFA` / `PIM-NO-APPROVAL` | A privileged role that activates without MFA, or a tenant-takeover role (Global, Privileged Role, Privileged Authentication Administrator) without approval |
| `PIM-LONG-ACTIVATION` / `PIM-PERMANENT-ACTIVE` | Activations longer than 8 hours, or permanent active assignments allowed |
| `CA-NO-MFA-ADMINS` / `CA-NO-MFA-ALL` | No enabled policy requires MFA for admins, or for all users, on every app without conditions |
| `CA-LEGACY-AUTH` | Legacy authentication isn't blocked |
| `CA-EXCLUDES-ROLES` / `CA-EXCLUDES-ADMINS` | An MFA policy excludes admin roles, or excludes users who hold privileged roles (fine for break-glass accounts) |
| `CA-REPORT-ONLY` / `CA-DISABLED` | Policies that are report-only or off |
| `LP-REDUCE` | A privileged Entra role whose holder's changes in the audit window are all covered by a smaller role |
| `LP-UNUSED` | A standing privileged Entra role with no directory changes in the audit window (break-glass accounts excluded) |

```powershell
azs identity scan --subscription <id> --out estate.identity.json                 # scan identity
azs identity import --in access-collection.zip --out estate.identity.json        # from the offline script
azs identity report --in estate.identity.json --csv csv\ --html identity.html    # report; exit 9 when any finding is high
```

Offline: `collect-access.ps1` runs on its own, with PowerShell 7 and the Azure CLI only. It doesn't need AzScope or the network script. Every release publishes it next to the MSI, and `azs collect-script --module access` and the Access tab also write it. Its options are `-Subscription <id>`, `-Subscriptions <id>,<id>`, `-SkipEntra` (no Entra roles or Conditional Access), `-SkipAudit` (no audit log), `-AuditDays <1-30>`, `-SkipDirectory` (no Microsoft Graph at all) and `-OutDir`. It runs only `az account show`, `az version` and `az rest --method get`. Import its zip with Import offline collection in the app or `azs identity import`. It becomes an identity snapshot and never touches an open network snapshot.

Exports add `access-entra-roles.csv`, `access-pim-settings.csv`, `access-conditional-access.csv` and `access-least-privilege.csv`, and the HTML access report has Entra, least-privilege and Conditional Access sections. The script keeps only the activity name, category, time and result of each audit entry.

The **Entra role report** is one HTML file for sharing or printing to PDF: every user with an Entra role, the roles they hold (permanent, PIM-eligible or through a group), the minimum role that covers what they changed, and the changes behind it. Save it with **Download role report** on Entra > Users, or `azs identity report --in estate.identity.json --entra-report entra-roles.html`. Someone whose audit log hasn't been read has no minimum role, so use **Read everyone listed** first. Roles Microsoft doesn't mark as privileged are listed but not reviewed.

Access data holds people's names, so a redacted review pack leaves it out.

---

[Back to the README](../README.md)
