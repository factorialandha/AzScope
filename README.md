<p align="center"><img src="assets/logo/png/azscope-128.png" width="96" height="96" alt="AzScope logo"></p>

# AzScope

Windows desktop app that reads Azure network configuration as the signed-in user and draws the network flow: how each subnet reaches the internet and on-premises, through which firewall or gateway, and where traffic bypasses the intended path.

It never writes to Azure and never reads secrets such as VPN shared keys.

AzScope is an independent open source project. It is not affiliated with, endorsed by or supported by Microsoft. Microsoft, Azure and Microsoft Entra are trademarks of the Microsoft group of companies.

## What it shows

- **Diagram**, grouped by subscription and VNet, with layers for internet, on-premises, east-west and peering paths. Click a subnet to trace its paths hop by hop.
- **Egress**: per subnet, how it reaches the internet (default outbound, NAT gateway, instance public IP, load balancer outbound, Azure Firewall, third-party NVA, forced tunnel, or none on a private subnet), following Azure's order of precedence. AKS node subnets take their class from the cluster's outbound type (load balancer or AKS-managed NAT gateway), and a cluster built for userDefinedRouting whose subnet goes straight to Internet is called out. App Service apps integrated into a subnet without "route all" are named on that subnet's path, because their internet traffic leaves from App Service's shared outbound IPs instead. A third-party NVA is named by product (Palo Alto, Fortinet, Check Point and others) when its VM's marketplace plan or image says so; the scan reads only each VM's image and plan for this; and how it reaches on-premises (ExpressRoute or VPN, with or without a firewall in the path), plus the NSG verdict.
- **Routes**: the computed route table per subnet (system, BGP and user routes, longest prefix wins), or the effective routes when the optional role is granted.
- **Firewall rules**: Azure Firewall policy rules flattened in processing order (DNAT, network, application; parent policy first), searchable.
- **NSG rules**, with rules open to the internet and rules that can never match (shadowed by an earlier rule) highlighted.
- **Hybrid** (gateways, connections, circuits, learned routes, and Azure Route Server with its BGP peers; with effective state on, the routes NVAs advertise to Route Server are read with `az network routeserver peering list-learned-routes` and go into every subnet's computed routes, so an NVA's default route changes the egress class. Without them, `ROUTESERVER-ROUTES-UNKNOWN` says egress there is worked out from route tables only) and **DNS** (each VNet's DNS servers, who serves them, and which private DNS zones resolve there; DNS Private Resolver inbound endpoints and forwarding rulesets, so you can see which domains each VNet forwards where. A rule that forwards to a public IP is flagged as `DNS-FORWARD-PUBLIC`).
- **Findings**, for example firewall bypass, default outbound access, asymmetric routing, overlapping address space, open inbound rules and shadowed NSG rules.
- **Changes**: compare the open snapshot with an earlier one (Open > Compare with earlier snapshot). Changed routes, rules and peerings, subnets whose egress path changed, and new or resolved findings; changes that weaken security are flagged for review.
- **Scope**: what was scanned, coverage per subscription, and references to resources outside the scope.
- **Access** (Azure RBAC): who holds which role where. See [Access](#access-azure-rbac).

## Exports

| Format | Contents |
| --- | --- |
| Visio (.vsdx) | Overview page plus a page per subscription, a layer per path type, resource icons, containers and shape data |
| draw.io (.drawio) | The same diagram, editable in diagrams.net |
| PNG / SVG | The diagram as shown |
| Interactive HTML | One self-contained file that opens offline in any browser: the same diagram with layer toggles, click a subnet to trace its paths, pan and zoom, plus Egress, Findings, Firewall rules and Scope tabs. Follows light or dark, and prints cleanly |
| JSON + CSV | The snapshot (re-openable in the app) and one CSV per table |
| Identity report (HTML) | Role assignments and risky findings in one self-contained file, from an identity snapshot (Export > Access report, or `azscope identity report --html`) |

## Sign-in and permissions

AzScope only uses **your own delegated sign-in**. There is no app registration, service principal, client secret, certificate, managed identity or `DefaultAzureCredential`.

Sign-in methods, in the order Automatic tries them:

1. Azure CLI (`az login`)
2. Azure PowerShell (`Connect-AzAccount`)
3. Interactive browser sign-in

Device code sign-in is available for machines where a browser sign-in is blocked. Interactive sign-in uses the Azure CLI's public client id, so no tenant needs to consent to a new app. If your tenant blocks it, set `PublicClientId` in `%LocalAppData%\AzScope\settings.json` (or `--client-id` on the CLI) to a public client your admin provides. Tokens stay in the operating system's credential store.

**Reader** on the subscriptions is enough for everything except effective and BGP-learned routes. For those, grant the optional custom role **Network Effective State Reader** (read-only actions only, ideally PIM-eligible):

```powershell
azscope role --out network-effective-state-reader.json   # or Export > Save role definition in the app
# edit AssignableScopes, then:
az role definition create --role-definition network-effective-state-reader.json
```

Without it, the scan falls back to computed routes and says so.

### Read-only guarantee

Every HTTP request goes through an allow-list. GET is allowed, and POST only to Resource Graph queries and the read-only effective route, effective NSG, learned route and BGP status operations. Anything else, and any path containing `sharedKey` or `listKeys`, is refused before it leaves the machine.

## Single-subscription mode

Scan exactly one subscription without listing tenants or other subscriptions. Pick **One subscription** in the scan dialog, or:

```powershell
azscope scan --subscription 00000000-0000-0000-0000-000000000000 --out snapshot.json --vsdx network.vsdx
```

Use the subscription id (a GUID); `az account show --query id -o tsv` prints it. Peerings, hub firewalls and gateways in other subscriptions appear as dashed **Outside scope** placeholders. `--follow-references` reads those referenced resources by id (when you have access) without enumerating their subscriptions.

## Releases

Changes flow `preview` to `beta` to `main`. Pushes only run the tests and build; nothing is signed or published until a maintainer starts a release run by hand. A release run on `main` publishes a GitHub Release, `v<version>`, which is the latest stable release. A release run on `preview` or `beta` publishes a GitHub pre-release of the next version, `v<version>-preview.<run>` or `v<version>-beta.<run>`, with the same signed MSI, portable zip and collection scripts. Pre-releases are never marked as latest, and only the 5 newest of each are kept.

## Offline mode (no connection to your tenant)

When AzScope shouldn't connect to Azure at all, collect the data with the Azure CLI and import it. Each module has its own script that runs on its own, so AzScope doesn't need to be installed where you run it. Every GitHub Release has the network script, `collect-network.ps1`, signed, next to the MSI.

```powershell
# Read collect-network.ps1, then run it where az is signed in. Azure Cloud Shell (PowerShell) works:
pwsh ./collect-network.ps1 -Subscription 00000000-0000-0000-0000-000000000000   # writes azscope-collection-<time>.zip
# Then, on the machine with AzScope (or "Import offline collection" in the app):
azscope import --in azscope-collection-20261123-0930.zip --out snapshot.json --vsdx network.vsdx
```

The script's options:
- `-Subscription <id>` collects one subscription, and nothing else is listed. `-Subscriptions <id>,<id>` collects several. With neither, it collects every subscription the CLI can see.
- `-FollowReferences` also reads peered VNets, parent firewall policies and IP groups outside the scope, by id.
- `-EffectiveState` also reads effective routes, NSG rules, BGP-learned routes and the Azure Virtual Network Manager security admin rules on each VNet. This needs the Network Effective State Reader role (admin rules need `Microsoft.Network/virtualNetworks/listNetworkManagerEffectiveSecurityAdminRules/action`).
- `-OutDir <folder>` sets where it writes.

`azscope collect-script --out collect-network.ps1` writes the same script, and the options given to it (`--subscription`, `--subscriptions`, `--effective`, `--follow-references`) become the script's defaults.

The script needs PowerShell 7.2 or later. It only reads:
- `az rest --method get` for ARM reads, including the firewall rules of SQL, PostgreSQL and MySQL servers and Service Bus and Event Hubs namespaces whose public endpoint is on.
- One Resource Graph query.
- With `-EffectiveState`, `az network nic show-effective-route-table`, `az network nic list-effective-nsg`, `az network vnet-gateway list-learned-routes` and `az rest --method post` on each VNet's `listNetworkManagerEffectiveSecurityAdminRules` (a read-only list action, body `{}`).

It never asks for VPN shared keys, and it blanks any `sharedKey` it sees before writing.

The import replays the recorded responses through the same discovery code as a live scan. The diagram, findings and every analysis therefore match a live scan of the same estate, and the tests check this. The snapshot is dated when the data was collected and is marked as imported.

What a collection can't do:
- It reads only the tenant the CLI is signed in to. For another tenant, run `az login --tenant` and collect again.
- B2B guest access isn't recorded.
- Refresh from ARM needs a live sign-in.


## Network report without the app (PowerShell only)

Every release has `AzScope-<version>-network-report.zip`. Unzip it anywhere. Nothing is installed. It collects with your own `az login` and writes the same single-page interactive HTML report the app exports (diagram, egress, findings, firewall rules and scope).

```powershell
pwsh ./New-NetworkReport.ps1 -Subscription 00000000-0000-0000-0000-000000000000 -Html network.html
pwsh ./New-NetworkReport.ps1 -FromZip azscope-collection-20261130-0930.zip -Html network.html   # no Azure access
```

It takes the same options as `collect-network.ps1` (`-Subscription`, `-Subscriptions`, `-EffectiveState`, `-FollowReferences`, `-OutDir`), plus `-FromZip` and `-Html`. The zip holds:
- `New-NetworkReport.ps1`, the main script.
- `collect-network.ps1`, the read-only collection, unchanged.
- `Render-NetworkReport.ps1`, which turns a collection into the report.
- `lib\`, AzScope's own analysis engine (`AzScope.Core.dll`, signed) and the libraries it uses.

The report comes from the app's own engine, so it matches the app's export exactly (the tests compare them byte for byte).

It needs **PowerShell 7.6 or later**, because the engine runs on .NET 10. Windows PowerShell 5.1 and PowerShell 7.5 can't load it, and the script says so before it collects anything. Collection alone (`collect-network.ps1`) still runs on 7.2. The engine runs in a separate PowerShell process, so Az modules already loaded in your session don't clash with it. Constrained Language Mode (some AppLocker or WDAC policies) doesn't allow loading it. There, collect with `collect-network.ps1` and render the zip on another machine.

## Access (Azure RBAC, Entra roles and Conditional Access)

Identity is a separate section with its own scan and its own file. It reads who holds which Azure role and which Entra role, and where, using your own sign-in (the one the network scan uses). It needs no app registration. Run it from the Identity section ("Scan access"), with `azscope identity scan`, or offline with its own script.

An identity scan is saved as `name.identity.json`, apart from the network snapshot, and is opened, saved and compared on its own. A network snapshot never holds identity data. The identity file holds names and sign-in names of role holders and the people Conditional Access names. From the authentication methods report it keeps only admins, privileged role holders and members without MFA, and counts everyone else. Keep it as safe as the snapshot. Snapshots saved before the split that still carry access data open as both: the network half and the identity half.

What it reads, with GET only:
- Role assignments at, above and below each subscription: the tenant root, management groups, the subscription, resource groups and resources.
- Every resource group and resource in each subscription (id, name, type and location only), so the By resource tab shows each one's effective access: what is assigned there and what it inherits from its resource group, subscription, management groups and the tenant root. Child resources with their own assignments (a blob container, say) appear under their resource. Deny assignments (`denyAssignments`, made by managed applications, deployment stacks and Blueprints) are read and shown on each scope they apply to, so access that one of them blocks isn't taken at face value. Role assignment conditions are listed in the CSV exports but not evaluated. `azscope identity scan --no-resources` and the script's `-SkipResources` leave the listing out: on very large subscriptions the listing makes the identity file noticeably bigger, so use them there if you don't need the By resource tab.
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
azscope identity scan --subscription <id> --out estate.identity.json                 # scan identity
azscope identity import --in access-collection.zip --out estate.identity.json        # from the offline script
azscope identity report --in estate.identity.json --csv csv\ --html identity.html    # report; exit 9 when any finding is high
```

Offline: `collect-access.ps1` runs on its own, with PowerShell 7 and the Azure CLI only. It doesn't need AzScope or the network script. Every release publishes it next to the MSI, and `azscope collect-script --module access` and the Access tab also write it. Its options are `-Subscription <id>`, `-Subscriptions <id>,<id>`, `-SkipEntra` (no Entra roles or Conditional Access), `-SkipAudit` (no audit log), `-AuditDays <1-30>`, `-SkipDirectory` (no Microsoft Graph at all) and `-OutDir`. It runs only `az account show`, `az version` and `az rest --method get`. Import its zip with Import offline collection in the app or `azscope identity import`. It becomes an identity snapshot and never touches an open network snapshot.

Exports add `access-entra-roles.csv`, `access-pim-settings.csv`, `access-conditional-access.csv` and `access-least-privilege.csv`, and the HTML access report has Entra, least-privilege and Conditional Access sections. The script keeps only the activity name, category, time and result of each audit entry.

Access data holds people's names, so a redacted review pack leaves it out.

## CLI

`azscope` runs the same engine headless:

```powershell
azscope scan --out snapshot.json --html report.html --csv csv\           # every subscription you can see
azscope scan --subscriptions <id>,<id> --effective --out snapshot.json   # chosen subscriptions, effective routes
azscope export --in snapshot.json --vsdx network.vsdx --drawio network.drawio --svg network.svg
azscope sample --out sample.json --vsdx sample.vsdx                      # built-in sample estate, no Azure needed
azscope diff --old last-week.json --new today.json --csv changes.csv      # exit code 3 when a change needs review
azscope refresh --in snapshot.json --subnet <subnet id> --out snapshot.json  # re-read one subnet's resources from ARM
azscope reach --in snapshot.json --from vnet-app-prod/snet-api --to 10.20.1.10 --port 1433  # can it get there?
```

`azscope exposure --in snapshot.json` lists every inbound path from the internet: VMs with their own public IP, public load balancer rules, Application Gateways, Azure Firewall DNAT rules, and PaaS resources whose own public endpoint is reachable (see below). For each it shows the ports, what is in front (nothing, a WAF or the firewall), the NSG rule that admits it and a risk. `--only-unfiltered` keeps the ones with no firewall or WAF in front. The same table is written as `internet-exposure.csv` with `--csv`.

**PaaS public endpoints.** The scan also reads the network settings of Storage accounts, Key Vaults, SQL servers, PostgreSQL and MySQL flexible servers, Cosmos DB accounts, container registries, Service Bus and Event Hubs namespaces, Azure AI services accounts and AI Search services, with Reader only: whether public network access is on, the service firewall's default action and IP rules, and private endpoints. SQL-style firewall rules and Service Bus and Event Hubs rule sets are read with a GET each, only where public access is on. Keys, connection strings and data are never read. Each endpoint that any internet address can reach (all networks, or a 0.0.0.0-255.255.255.255 rule), that any Azure tenant can reach (the "Allow Azure services" rule), or that listed addresses can reach is a row in Exposure. The first two are also findings, `PAAS-PUBLIC-OPEN` and `PAAS-AZURE-SERVICES`; an endpoint limited to listed addresses or VNets isn't. Snapshots and offline collections from before this version didn't read them, and Exposure says so.

**Web entry points.** Exposure also lists App Service and Function apps and Container Apps reachable from the internet (from their access restrictions: a site's `config/web` page is read for that, never app settings or connection strings, which the read-only guard refuses), AKS clusters whose API server is public, API Management gateways that aren't internal, and Front Door profiles with their WAF policy and mode. An App Service app counts as private when public access is off, when it is unset and the app has a private endpoint (which turns it off), or when the app runs in an internal (ILB) App Service Environment; these need no `config/web` read. When an app's advanced tool (Kudu/SCM) site has its own rules and they leave it open while the app is restricted, it gets its own row. Findings: `WEBAPP-PUBLIC-DIRECT` (an app open to any address with nothing in front), `WEBAPP-SCM-OPEN` (an open Kudu site on a restricted app), `ORIGIN-BYPASS` (a Front Door or Application Gateway origin that also accepts traffic directly, so its WAF can be gone around), `WEBAPP-ANY-FRONTDOOR` (the AzureFrontDoor.Backend tag without an X-Azure-FDID header check), `AKS-API-PUBLIC`, `FRONTDOOR-NO-WAF` and `FRONTDOOR-WAF-DETECTION`.

**Deployment slots.** Each App Service deployment slot is an entry point of its own, with its own public access setting, private endpoints and access restrictions (its `config/web` is read the same way). A slot open to any address is `WEBAPP-SLOT-OPEN`, and the finding says when its production app is private, restricted or behind Front Door, since the slot then goes around that.

**Front Door WAF per endpoint.** For Front Door Standard/Premium the scan reads each endpoint's routes, the custom domains and the security policies (API version 2026-07-01, which shows route-level and profile-level WAF attachments), and works out the WAF for every domain a route answers on: route scope first, then domain, then profile, as Front Door does. Exposure has one row per endpoint, and `FRONTDOOR-NO-WAF` / `FRONTDOOR-WAF-DETECTION` are raised per endpoint, naming the domains that have no WAF (or a WAF on only some paths). Classic Front Door is judged per frontend endpoint from its routing rules. Snapshots and offline collections from before this (no `frontDoorRoutes` in the manifest) keep the profile-level view instead of guessing.

**Edge protection.** `DDOS-NOT-PROTECTED` lists, per VNet, public IPs on its resources (VMs, load balancers, Application Gateways, firewalls, VPN and ExpressRoute gateways) that neither a DDoS Network Protection plan on the VNet nor DDoS IP Protection on the IP covers. `FW-THREATINTEL-WEAK` and `FW-IDPS-WEAK` flag an Azure Firewall whose threat intelligence or Premium IDPS is off or only alerts; with a parent policy, the stricter mode of the two counts, as in Azure. Both come from the same Resource Graph read as the rest of the scan, so the offline script needs nothing new; a snapshot taken before this version shows no DDoS or IDPS finding rather than a wrong one.

**Exposure and identity together.** With a network snapshot and an identity file open at the same time, a path to a VM or app whose managed identity holds Owner, Contributor, User Access Administrator, Role Based Access Control Administrator (or a custom role that can write role assignments) ranks one level higher, two when the role is at subscription scope or above, and the Identity roles line in that path's details on the Exposure tab says which. The join happens in memory; the two files stay separate. The scan reads each VM's and app's managed identity object ids for this.

**Defender for Cloud.** The scan reads each subscription's Defender for Cloud recommendations (assessments, a read that Reader allows) and keeps the open ones. The Exposure tab (in each path's details) and its CSV list those on each path's entry point, target, NIC and VM, so what Defender already flagged sits next to the path that makes it urgent. They don't change the risk. Attack paths aren't read. From 20 subscriptions up, the scan asks Resource Graph once (`securityresources`, unhealthy assessments only, four columns) instead of listing each subscription; if Resource Graph refuses, it lists each subscription as before. The offline script does the same (`-DefenderGraphFrom` changes the threshold) and keeps only the open recommendations' name, severity and resource, not their descriptions and remediation text.

**Flow logs.** The scan reads Network Watcher flow logs in the same Resource Graph query. `FLOWLOG-MISSING` (Low) names, per VNet, the internet-facing resources (anything with a public IP) that no enabled flow log covers, so there's no record of who connected to them. A flow log on the VNet, the subnet, the NIC or an NSG on either counts. VNets without public-facing resources aren't flagged. Snapshots and offline collections made before this version didn't read flow logs, so they show no flow log finding.

**Network Manager admin rules.** With effective state on, the scan lists the Azure Virtual Network Manager security admin rules in effect on each VNet. Exposure applies them before the NSGs, as Azure does: a Deny rule closes a port whatever the NSGs allow, Always Allow opens it without asking the NSGs, and Allow leaves the decision to them. `AVNM-ALWAYS-ALLOW-INTERNET` flags an Always Allow rule from any internet address, which no NSG in that VNet can override. Reachability doesn't use admin rules yet.

**Ask Network Watcher.** In the app, after a Reachability check, *Ask Network Watcher* asks Azure itself about the same flow from a VM in the source subnet: the next hop (`nextHop`) and, for TCP and UDP, whether the NSGs let it out (`ipFlowVerify`). It runs only when you press it (*Cancel check* stops waiting, and a new Reachability check cancels it too), needs a running VM, a Network Watcher in that region and the Network Effective State Reader role (`networkWatchers/read`, `nextHop/action`, `ipFlowVerify/action`), and installs or changes nothing. It is live only: imported collections can't ask.

**IPv6 and mixed egress.** Exposure checks every public IP on a NIC, so a dual-stack VM's IPv6 address is tested on its own with an IPv6 source: an NSG rule from `0.0.0.0/0` covers IPv4 only, and one from `::/0` covers IPv6 only, as in Azure. `MIXED-EGRESS` flags a subnet whose internet traffic goes through a firewall or appliance while narrower routes send some public ranges elsewhere, usually straight to the internet (for example `0.0.0.0/0` to the firewall but `52.96.0.0/14` to Internet). Microsoft's Azure KMS activation routes for forced tunnelling are expected and not flagged; routes whose prefix is a service tag are named as such and rated Low. A public load balancer's IPv6 frontend is checked with an IPv6 source, like a VM's IPv6 public IP.

`azscope pack --in snapshot.json --out review.zip` builds a design-review pack: the interactive HTML, Visio, draw.io and SVG diagrams, every CSV and a `summary.md` of findings, guardrails, internet exposure, unused resources and overlaps, in one zip. The snapshot itself is not included. `--redact` first replaces subscription, tenant, resource group and resource names with stand-ins (vnet-01, nsg-03) and remaps IP addresses with a keyed, prefix-preserving scheme. Every path, finding and guardrail comes out the same, but the identifiers don't. Locations, SKUs, service tags, ports, reserved subnet names and privatelink zone names are kept, because the analysis needs them. Each pack uses a new key, so two redacted packs can't be lined up against each other.

`azscope ip --in snapshot.json` is the IP address planner. It shows how full each subnet is (Azure keeps 5 addresses in each), the free ranges left in each VNet as the largest aligned blocks, and overlapping ranges between VNets, on-premises and peered VNets outside the scan. `--check 10.40.0.0/16` lists everything a proposed prefix would overlap (VNet spaces, peered ranges, on-premises, prefixes learned over BGP and Virtual WAN hubs), naming each one, and exits with 8 when it isn't free. Subnet use is written as `ip-usage.csv` with `--csv`.

`azscope orphans --in snapshot.json` lists network resources nothing uses: unattached public IPs, NSGs and route tables, empty subnets, VPN and ExpressRoute gateways with no connections, and NAT gateways on no subnet. Each has a reason and an approximate monthly list price before discounts, so the costly ones come first. It only reports and never deletes anything. The same table is written as `orphans.csv` with `--csv`.

`azscope guardrails --in snapshot.json` checks the snapshot against six landing-zone rules, per subscription: spokes egress through the firewall (`egress`), no RDP or SSH open to the internet (`mgmt`), every subnet has an NSG (`nsg`), on-premises traffic is inspected (`onprem`), public IPs only on infrastructure: firewall, gateways, NAT gateway, Application Gateway, Bastion and public load balancers (`pip`) and privatelink zones linked to the hub (`dns`). Each cell is pass, fail with the failing resources, or n/a with the reason. A spoke whose next hop is outside a single-subscription scan passes as inferred, and an estate with no hub firewall or gateway in scope is n/a for `egress` and `onprem`. `--off mgmt,dns` hides rules from the report and the CSV; it never changes anything in Azure. `--csv guardrails.csv` writes the table, and the exit code is 7 when any rule that is turned on fails.

Each guardrail cell also says which Azure Policy backs it in that subscription: enforced by a Deny policy, Deny but the assignment doesn't enforce it, audited only, applied by a deploy or modify policy, assigned with no compliance data yet (effect not known), or no recognised policy (observed here, not known to be enforced). Which policy backs a guardrail comes from the assignments that apply to the subscription (including those inherited from management groups, less those whose `notScopes` name the subscription or a management group above it, which the Resource Graph query reads from the subscription's `managementGroupAncestorsChain`) and, for initiatives, their member definitions; the latest compliance summary for network resources (`policyStates/latest/summarize`, a read) adds the effect and the non-compliant count, because a policy with nothing non-compliant can be missing from it. Built-in definitions are recognised by id and custom ones, such as Azure Landing Zones' `Deny-Subnet-Without-Nsg`, by name or initiative reference id.

`azscope reach` checks one flow against a saved snapshot, hop by hop: source NSGs, routes, Azure Firewall rules, peerings and the destination NSGs. Each hop is marked **confirmed** when it comes from Azure's effective routes or effective security rules, or **inferred** when it is worked out from configuration. It exits with 0 when the flow is allowed, 5 when it is blocked and 6 when the snapshot can't tell, for example when only an FQDN application rule could allow it. It never calls Azure.

`--auth auto|cli|powershell|browser|devicecode` and `--tenant <id>` choose how to sign in.

A long scan can outlive its sign-in. When that happens, the app keeps what it has read and carries on from there when you sign in and start the same scan again. `azscope` saves a `.checkpoint.json` next to `--out`, exits with code 4, and carries on with `--resume <file>`. The checkpoint holds the same data as a snapshot, so keep it where you keep snapshots; it is deleted once the resumed scan finishes.

Snapshots hold IP addresses and rule sets. Add `--encrypt` to save the snapshot and any checkpoint encrypted with Windows DPAPI for your account, so only you on this machine can open them. Encrypted snapshots open in the app and in `azscope` like plain ones.

## Why WPF on .NET 10

- Windows desktop is the target, and WPF is the most mature native option: fast, accessible (UI Automation), keyboard-friendly and with no browser runtime to ship.
- Its resource dictionaries make theming straightforward: light and dark follow Windows, with a toggle in the top bar, and colours, fonts and the product name are swappable tokens in `src/AzScope.App/Themes/`.
- The diagram is drawn on a native canvas from the same layout the Visio and draw.io exports use, so what you see is what you export.
- All logic lives in `AzScope.Core` (plain `net10.0`, no UI), shared by the app and the CLI and tested on Linux. Another front end later only needs a new shell over Core.
- It builds on Linux CI with `EnableWindowsTargeting`, and publishes as one self-contained `AzScope.exe`.

## Layout

```
src/AzScope.Core   model, auth, discovery, analysis, layout, exports (no UI)
src/AzScope.App    WPF desktop app (AzScope.exe)
src/AzScope.Cli    headless CLI (azscope.exe)
tests/                   xunit tests for Core
installer/               WiX MSI (built on Windows only)
ci/pipeline.yml          Outpost CI: tests on Linux, Windows build and MSI, signing and GitHub release on main
```

## Install

Each release on [GitHub Releases](https://github.com/factorialandha/AzScope/releases) has:

- `AzScope-<version>-x64.msi`: per-machine installer with a Start menu shortcut, and `azscope` added to PATH. Upgrades in place; silent install with `msiexec /i AzScope-<version>-x64.msi /qn`.
- `AzScope-<version>-x64-portable.zip`: two signed executables, no install needed. The portable `AzScope.exe` carries WPF's native DLLs inside it. On its first start it unpacks them (about 8 MB) to `%TEMP%\.net\AzScope\<hash>\`, a new folder for each build, and .NET never removes them. Delete old folders there when you like. The installed app keeps those DLLs next to the exe and unpacks nothing.

Releases are built, signed and published by Outpost (`ci/pipeline.yml`) when a maintainer starts a release run on `main`, tagged `v<Version>` from `Directory.Build.props`. Bump the version there before promoting beta to main, or the release step finds the tag already exists.

## Build

```powershell
dotnet test
dotnet run --project src/AzScope.App
dotnet publish src/AzScope.App -c Release -r win-x64 --self-contained -p:PublishSingleFile=true
```

Requires the .NET 10 SDK.

To build the MSI locally: `dotnet publish` the app and CLI into `dist/payload` as `ci/pipeline.yml` does, then run `dotnet build installer -c Release`. When you rebuild it with a different `-p:Version`, add `--no-incremental`. Without it the incremental build looks for the old version's output and fails with MSB3030.

## Icons

The diagram icons are AzScope's own, drawn for this project and covered by its MIT license. Their SVG sources and the script that draws them are in `assets/diagram-icons/`. The draw.io export names shapes from draw.io's own built-in Azure library, which draw.io supplies; AzScope ships none of Microsoft's icons.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in a public issue.

## License

[MIT](LICENSE). Third-party material (the Enterprise Access Model classification and the Entra audit activity list) keeps its own terms: see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
