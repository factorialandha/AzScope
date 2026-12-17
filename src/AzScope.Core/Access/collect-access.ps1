#Requires -Version 7.2
<#
.SYNOPSIS
Read-only. Makes no changes. Lists every az command it runs.

AzScope offline collection, Access module (Azure RBAC, Entra roles and Conditional Access). Script version __TOOL_VERSION__.

.DESCRIPTION
Runs on its own: it doesn't need AzScope installed, and it doesn't need the network collection script. Run it
where the Azure CLI is signed in (az login), for example Azure Cloud Shell in PowerShell mode, or PowerShell 7 on
your PC. It writes a zip that you open in AzScope with "Import offline collection" (or: azs identity import --in <zip> --out name.identity.json).
AzScope itself never connects to your tenant.

It is read-only. It runs only:
  az account show, az version      who is signed in, and the CLI version
  az rest --method get             ARM reads under each subscription (with -ManagementGroup, first
                                   Microsoft.Management/managementGroups/{id}/descendants to find them):
                                     resourcegroups, resources                      (unless -SkipResources) only the id,
                                                                                    name, type and location of each
                                     Microsoft.Authorization/roleAssignments        who holds which role, where
                                     Microsoft.Authorization/roleDefinitions        what each role allows
                                     Microsoft.Authorization/roleEligibilityScheduleInstances, roleAssignmentScheduleInstances
                                                                                    PIM eligible and activated assignments
                                   and Microsoft Graph reads (unless -SkipDirectory):
                                     /v1.0/roleManagement/directory/...             Entra roles: definitions, assignments,
                                                                                    PIM eligible and activated (unless -SkipEntra)
                                     /v1.0/policies/roleManagementPolicyAssignments PIM settings per Entra role
                                     /v1.0/identity/conditionalAccess/policies      Conditional Access policies
                                     /v1.0/policies/identitySecurityDefaultsEnforcementPolicy
                                                                                    whether security defaults are on
                                     /v1.0/policies/authenticationMethodsPolicy     which sign-in methods are allowed
                                     /v1.0/reports/authenticationMethods/userRegistrationDetails
                                                                                    which methods each user has registered
                                                                                    (MFA, passwordless); never the methods'
                                                                                    phone numbers, keys or secrets
                                     /v1.0/auditLogs/directoryAudits filtered by who made the change
                                                                                    what each Entra role holder changed, for the
                                                                                    least-privilege review (unless -SkipAudit). Only
                                                                                    the activity name, category, time and result
                                                                                    of each entry are kept.
                                     /v1.0/users, /v1.0/groups, /v1.0/servicePrincipals filtered by id
                                                                                    names, guest or member, enabled or disabled
                                     /v1.0/me?$select=id                            your own object id, to see whether you
                                                                                    consented to Graph Command Line Tools
                                     /v1.0/groups/{id}/transitiveMembers            who is in each group that holds a role
                                                                                    (up to __MAX_GROUPS__ groups, Entra-role groups first)
                                     /v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances
                                                                                    who can activate a membership of those
                                                                                    groups through PIM for Groups

PIM eligibility for Entra roles: the Azure CLI's Graph token never carries RoleEligibilitySchedule.Read.Directory, so
eligible Entra roles are refused even to a Global Administrator. When that happens the script:
  1. checks with az rest (GET /v1.0/servicePrincipals and /v1.0/oauth2PermissionGrants) whether your tenant has
     already consented to a read permission for PIM (RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory
     or RoleManagement.Read.All) for Microsoft Graph Command Line Tools, Microsoft's own app behind Connect-MgGraph;
  2. only if it has, and the Microsoft.Graph.Authentication module is installed, signs you in with Connect-MgGraph for
     exactly those permissions (so there is no consent prompt) and reads the same PIM lists with Invoke-MgGraphRequest
     -Method GET, then Disconnect-MgGraph;
  3. otherwise records the refusal, and AzScope says eligible roles weren't read.
Eligible role holders then count as role holders: their audit log is read and their names looked up.
PIM for Groups eligibility (PrivilegedEligibilitySchedule.Read.AzureADGroup) is read the same way: Graph Command Line Tools
only where the tenant already consented to that permission for it. People inside, or eligible for, a group that holds
an Entra role have their audit log read too, up to the same total.
It never consents, never activates a role and never changes anything. -NoPimSignIn skips step 2 for both.
It never reads secrets, keys or credentials, and it changes nothing in Azure or the directory. Read it before you run it.

The zip holds people's names and sign-in names. Keep it as safe as a snapshot, and delete it once imported.

.PARAMETER Subscription
One subscription id. No other subscription is listed or read.

.PARAMETER TenantOnly
Entra roles, PIM settings, Conditional Access and authentication methods only. They're tenant-wide, so no subscription is listed or read.

.PARAMETER Tenant
The tenant to read, by ID or domain. The Azure CLI reads the tenant it is signed in to, so sign in to that tenant first:
az login --tenant <id> --allow-no-subscriptions. The script checks it matches. Run it once per tenant to read several,
and import each zip.

.PARAMETER ManagementGroup
A management group id. Azure RBAC is read for every subscription under it, at any depth.

.PARAMETER Subscriptions
Several subscription ids. Leave out both to read every subscription the Azure CLI can see in its tenant.

.PARAMETER SkipDirectory
Don't read Microsoft Graph. Principals then show by object id, and deleted ones can't be told apart.

.PARAMETER SkipEntra
Don't read Entra roles, PIM settings or Conditional Access. Azure RBAC is still read.

.PARAMETER SkipResources
Don't list resource groups and resources. Role assignments are still read; the per-resource view then shows only the
scopes that have assignments.

.PARAMETER SkipAudit
Don't read the directory audit log, so there is no least-privilege review.

.PARAMETER AuditDays
How many days of the audit log to read, 1 to 30 (default 30). Entra keeps 7 days without a P1 licence.

.PARAMETER NoPimSignIn
Never sign in to Microsoft Graph Command Line Tools (Connect-MgGraph) to read PIM eligibility (Entra roles or PIM for
Groups) the Azure CLI can't.

.PARAMETER OutDir
Where to write the collection. A zip of the same name is made next to it.

.EXAMPLE
pwsh ./collect-access.ps1 -Subscription 00000000-0000-0000-0000-000000000000
#>
param(
    [string]$Subscription = '',
    [string[]]$Subscriptions = @(),
    [string]$ManagementGroup = '',
    [switch]$TenantOnly,
    [string]$Tenant = '',
    [switch]$SkipDirectory,
    [switch]$SkipEntra,
    [switch]$SkipResources,
    [switch]$SkipAudit,
    [ValidateRange(1, 30)][int]$AuditDays = 30,
    [switch]$NoPimSignIn,
    [string]$OutDir = (Join-Path (Get-Location) ("azscope-access-" + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
$PSNativeCommandUseErrorActionPreference = $false   # az failures are read from its exit code

$ApiAuthorization = '__API_AUTHORIZATION__'
$ApiPim = '__API_PIM__'
$ApiResources = '__API_RESOURCES__'
$ApiManagementGroups = '__API_MANAGEMENT_GROUPS__'
$ApiResourceList = '__API_RESOURCE_LIST__'
$EntraReads = @(__ENTRA_READS__)
__ENTRA_PATHS__
$Arm = 'https://management.azure.com'
$Graph = 'https://graph.microsoft.com'
$Utf8 = [Text.UTF8Encoding]::new($false)
$env:PYTHONIOENCODING = 'utf-8'
[Console]::OutputEncoding = $Utf8

$GuidPattern = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
if ($Subscription -and $Subscription -notmatch $GuidPattern) { throw "'$Subscription' is not a subscription id. Use the GUID (az account show --query id -o tsv)." }
$Subscriptions = @($Subscriptions | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($s in $Subscriptions) { if ($s -notmatch $GuidPattern) { throw "'$s' is not a subscription id." } }
if ($Subscription -and $Subscriptions.Count -gt 0) { throw 'Give -Subscription or -Subscriptions, not both.' }
if ($TenantOnly -and ($Subscription -or $Subscriptions.Count -gt 0)) { throw '-TenantOnly reads no subscription; leave out -Subscription and -Subscriptions.' }
if ($ManagementGroup -and ($Subscription -or $Subscriptions.Count -gt 0 -or $TenantOnly)) { throw 'Give -ManagementGroup on its own, without -Subscription, -Subscriptions or -TenantOnly.' }
if ($ManagementGroup -and $ManagementGroup -notmatch '^[A-Za-z0-9_.()-]{1,90}$') { throw "'$ManagementGroup' is not a management group id." }
if ($TenantOnly -and ($SkipEntra -or $SkipDirectory)) { throw '-TenantOnly reads only Entra, so it can''t skip it.' }
$Subscriptions = @($Subscriptions | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)

if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw 'The Azure CLI (az) was not found. Install it, or run this in Azure Cloud Shell.' }
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir 'calls') | Out-Null
$script:Calls = [Collections.Generic.List[object]]::new()
$script:Warnings = [Collections.Generic.List[string]]::new()
function Add-CollectionWarning([string]$Message) { Write-Warning $Message; $script:Warnings.Add($Message) }

function Get-Status([string]$Text) {
    switch -Regex ($Text) {
        'Forbidden|AuthorizationFailed|Authorization_RequestDenied|Insufficient privileges' { return 403 }
        'Not Found|NotFound|ResourceNotFound|SubscriptionNotFound' { return 404 }
        'Unauthorized|InvalidAuthenticationToken|ExpiredAuthenticationToken' { return 401 }
        'Too Many Requests|TooManyRequests|throttl' { return 429 }
        'Bad Request|BadRequest|InvalidRequest' { return 400 }
        default { return 500 }
    }
}

# On Windows the Azure CLI is az.cmd, a batch file, and cmd.exe would read an unquoted & ( ) or % in a URL as its own
# syntax. Such arguments go in double quotes, as the Azure CLI documents for PowerShell; az never sees the quotes.
$AzIsBatch = $IsWindows -and ((Get-Command az -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Extension -in '.cmd', '.bat')
if ($AzIsBatch) { $PSNativeCommandArgumentPassing = 'Windows' }
function Protect-AzArg([string]$Value) {
    if ($AzIsBatch -and $Value -match "[&|<>^()%! ']" -and -not $Value.StartsWith('"')) { return '"' + $Value + '"' }
    $Value
}

function Invoke-Az([string[]]$AzArgs) {
    Write-Host ("  az " + ($AzArgs -join ' '))   # every command is shown before it runs
    $passed = @($AzArgs | ForEach-Object { Protect-AzArg $_ })
    for ($attempt = 1; ; $attempt++) {
        $errFile = [IO.Path]::GetTempFileName()
        try {
            $out = & az @passed --only-show-errors -o json 2> $errFile
            $code = $LASTEXITCODE
            $err = [IO.File]::ReadAllText($errFile)
        } finally { Remove-Item $errFile -ErrorAction SilentlyContinue }
        if ($code -eq 0) {
            $text = ($out -join "`n").Trim()
            return [pscustomobject]@{ Status = 200; Text = $(if ($text) { $text } else { '{}' }) }
        }
        $status = Get-Status $err
        if ($status -in 429, 500 -and $attempt -lt 4) { Start-Sleep -Seconds (5 * $attempt); continue }
        $json = $null
        if ($err -match '(\{.*\})') { try { $null = $Matches[1] | ConvertFrom-Json -Depth 20; $json = $Matches[1] } catch { } }
        if (-not $json) {
            $message = ($err -replace '^\s*ERROR:\s*', '').Trim()
            $json = [ordered]@{ error = [ordered]@{ code = 'AzCliError'; message = $message } } | ConvertTo-Json -Depth 5 -Compress
        }
        return [pscustomobject]@{ Status = $status; Text = $json }
    }
}

function Save-Call([string]$Method, [string]$Path, $Result, [string[]]$Keep = @(), [string[]]$KeepBulk = @()) {
    $file = 'calls/{0:D5}.json' -f ($script:Calls.Count + 1)
    $text = $Result.Text
    if ($Keep.Count -gt 0 -and $Result.Status -eq 200) {
        # Keep only the named fields of each item (and the next-page link), so nothing else is written to the zip.
        $node = [Text.Json.Nodes.JsonNode]::Parse($text)
        $out = [Text.Json.Nodes.JsonObject]::new()
        $arr = [Text.Json.Nodes.JsonArray]::new()
        foreach ($item in @($node['value'].AsArray())) {
            $o = [Text.Json.Nodes.JsonObject]::new()
            # A bulk job's details say what kind of job it was; they're kept for bulk job entries only.
            $fields = $Keep
            $activity = $item['activityDisplayName']
            if ($KeepBulk.Count -gt 0 -and $null -ne $activity -and [string]$activity -match '(?i)bulk ?job|\(bulk\)') { $fields = $Keep + $KeepBulk }
            foreach ($k in $fields) { $v = $item[$k]; if ($null -ne $v) { $o[$k] = [Text.Json.Nodes.JsonNode]::Parse($v.ToJsonString()) } }
            # Only actions on someone or something else count as changes: their own sign-in steps, or an entry with no
            # real target other than themselves (no id, or the all-zeros id), don't. Worked out here because the targets
            # aren't kept.
            # A bulk job acts on the people or groups in its file, which aren't listed as targets, so it's always kept.
            if ($KeepBulk.Count -gt 0 -and $fields.Count -eq $Keep.Count) {
                $who = ''; $ib = $item['initiatedBy']; if ($null -ne $ib -and $null -ne $ib['user'] -and $null -ne $ib['user']['id']) { $who = [string]$ib['user']['id'] }
                # A JsonObject enumerates as its properties, so the targets are walked by index, never piped.
                $others = 0; $tr = $item['targetResources']
                if ($null -ne $tr) {
                    $list = $tr.AsArray()
                    for ($i = 0; $i -lt $list.Count; $i++) {
                        $t = $list[$i]
                        $tid = if ($null -ne $t -and $null -ne $t['id']) { [string]$t['id'] } else { '' }
                        if ($tid -and $tid -ne '00000000-0000-0000-0000-000000000000' -and $tid -ne $who) { $others++ }
                    }
                }
                if (([string]$item['category'] -eq 'Authentication') -or $others -eq 0) { $o['onlySelf'] = $true }
            }
            $arr.Add($o)
        }
        $out['value'] = $arr
        $link = $node['@odata.nextLink']; if ($null -ne $link) { $out['@odata.nextLink'] = $link.ToString() }
        $text = $out.ToJsonString()
    }
    [IO.File]::WriteAllText((Join-Path $OutDir $file), $text, $Utf8)
    $script:Calls.Add([ordered]@{ method = $Method; path = $Path; status = $Result.Status; file = $file })
}

function Has([object]$o, [string]$name) { $null -ne $o -and $o -isnot [string] -and $null -ne $o.PSObject.Properties[$name] }
function Prop([object]$o, [string]$name) { if (Has $o $name) { $o.$name } else { $null } }

# GET, following nextLink (ARM) or @odata.nextLink (Graph). Every page is recorded under the path that was asked for.
function Get-Paged([string]$Base, [string]$Path, [int]$MaxPages = 0, [string[]]$Keep = @(), [string[]]$KeepBulk = @()) {
    $items = [Collections.Generic.List[object]]::new()
    $status = $null; $doc = $null; $next = $Path; $page = 0; $errText = ''
    while ($next) {
        if ($MaxPages -gt 0 -and $page -ge $MaxPages) { break }
        $page++
        $r = Invoke-Az @('rest', '--method', 'get', '--url', "$Base$next")
        Save-Call 'GET' $next $r $Keep $KeepBulk
        if ($null -eq $status) { $status = $r.Status; if ($r.Status -ne 200) { $errText = $r.Text } }
        if ($r.Status -ne 200) {
            if ($page -gt 1) { Add-CollectionWarning "Page $page of $Path couldn't be read (status $($r.Status)), so that list is incomplete." }
            break
        }
        $doc = $r.Text | ConvertFrom-Json -Depth 100
        if (Has $doc 'value') { foreach ($v in @($doc.value)) { $items.Add($v) } }
        $link = Prop $doc 'nextLink'
        if (-not $link) { $link = Prop $doc '@odata.nextLink' }
        $next = if ($link) { ([Uri]$link).PathAndQuery } else { $null }
    }
    [pscustomobject]@{ Status = $status; Items = $items; Doc = $doc; Error = $errText }
}

function RoleGuid([string]$Id) { (($Id.TrimEnd('/') -split '/')[-1]).ToLowerInvariant() }

Write-Host '  az account show'
$account = (& az account show -o json --only-show-errors) | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or -not $account) { throw 'Not signed in to the Azure CLI. Run az login first.' }
Write-Host '  az version'
$azVersion = try { ((& az version -o json --only-show-errors) | ConvertFrom-Json).'azure-cli' } catch { '' }
Write-Host "Signed in as $($account.user.name) in tenant $($account.tenantId)"
if ($Tenant) {
    # az rest uses the signed-in tenant's token. A domain is checked against the tenant's own domains.
    $want = $Tenant.Trim().ToLowerInvariant()
    $ok = $want -eq ([string]$account.tenantId).ToLowerInvariant() -or $want -eq ([string](Prop $account 'tenantDefaultDomain')).ToLowerInvariant()
    if (-not $ok -and $want -notmatch $GuidPattern) {
        $t = Get-Paged $Arm "/tenants?api-version=2022-12-01"
        $ok = @($t.Items | Where-Object { ([string]$_.tenantId).ToLowerInvariant() -eq ([string]$account.tenantId).ToLowerInvariant() -and (@(Prop $_ 'domains') -contains $want -or [string](Prop $_ 'defaultDomain') -eq $want) }).Count -gt 0
    }
    if (-not $ok) { throw "The Azure CLI is signed in to tenant $($account.tenantId), not $Tenant. Run: az login --tenant $Tenant --allow-no-subscriptions, then run this again." }
}

# 1. Scope (the same reads AzScope makes, so the import replays them)
if ($TenantOnly) {
    Write-Host 'Tenant only: no subscription is listed or read.'
    $subIds = @()
} elseif ($ManagementGroup) {
    $mg = Get-Paged $Arm "/providers/Microsoft.Management/managementGroups/$([Uri]::EscapeDataString($ManagementGroup))/descendants?api-version=$ApiManagementGroups"
    if ($mg.Status -ne 200) { throw "Can't read management group $ManagementGroup (status $($mg.Status)). Check the id and your access." }
    $subIds = @($mg.Items | Where-Object { [string]$_.type -eq 'Microsoft.Management/managementGroups/subscriptions' } |
        ForEach-Object { ([string]$_.name).ToLowerInvariant() } | Where-Object { $_ -match $GuidPattern } | Select-Object -Unique)
} elseif ($Subscription) {
    $Subscription = $Subscription.ToLowerInvariant()
    $s = Get-Paged $Arm "/subscriptions/${Subscription}?api-version=$ApiResources"
    if ($s.Status -ne 200) { throw "Can't read subscription $Subscription (status $($s.Status)). Check the id and your access." }
    $subIds = @($Subscription)
} else {
    $list = Get-Paged $Arm "/subscriptions?api-version=$ApiResources"
    $subIds = @($list.Items | ForEach-Object { ([string]$_.subscriptionId).ToLowerInvariant() } |
        Where-Object { $Subscriptions.Count -eq 0 -or $Subscriptions -contains $_ } | Select-Object -Unique)
}
$sorted = [string[]]@($subIds)
[Array]::Sort($sorted, [StringComparer]::Ordinal)
if ($sorted.Count -eq 0 -and -not $TenantOnly) { Add-CollectionWarning 'No subscriptions are visible. If your Reader role is PIM-eligible, activate it and run this again.' }

# 2. Role assignments, role definitions and PIM schedules per subscription
$known = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$principals = [ordered]@{}
for ($i = 0; $i -lt $sorted.Count; $i++) {
    $id = $sorted[$i]
    Write-Host "Reading access in subscription $id ($($i + 1) of $($sorted.Count))"
    if ($i -eq 0) {
        # Built-in roles are the same everywhere, so the full list is read once.
        $defs = Get-Paged $Arm "/subscriptions/$id/providers/Microsoft.Authorization/roleDefinitions?api-version=$ApiAuthorization"
        foreach ($d in $defs.Items) { $null = $known.Add([string]$d.name) }
    }
    $refs = [Collections.Generic.List[object]]::new()
    $ra = Get-Paged $Arm "/subscriptions/$id/providers/Microsoft.Authorization/roleAssignments?api-version=$ApiAuthorization"
    if ($ra.Status -ne 200) { Add-CollectionWarning "Role assignments in $id couldn't be read (status $($ra.Status))."; continue }
    foreach ($a in $ra.Items) { $refs.Add((Prop $a 'properties')) }
    # Deny assignments (managed applications, deployment stacks, Blueprints): they block actions whatever role is held.
    $null = Get-Paged $Arm "/subscriptions/$id/providers/Microsoft.Authorization/denyAssignments?api-version=$ApiAuthorization"
    $el = Get-Paged $Arm "/subscriptions/$id/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=$ApiPim"
    foreach ($a in $el.Items) { $refs.Add((Prop $a 'properties')) }
    $null = Get-Paged $Arm "/subscriptions/$id/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=$ApiPim"
    if ($el.Status -ne 200) { Write-Host "  PIM schedules aren't readable here (status $($el.Status)); eligible assignments won't be shown." }
    if (-not $SkipResources) {
        # Resource groups and resources, for the per-resource view: only their id, name, type and location are kept.
        $null = Get-Paged $Arm "/subscriptions/$id/resourcegroups?api-version=$ApiResourceList" -Keep @('id', 'name', 'type', 'location')
        $null = Get-Paged $Arm "/subscriptions/$id/resources?api-version=$ApiResourceList" -Keep @('id', 'name', 'type', 'location')
    }

    $missing = [Collections.Generic.SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $refs) {
        $rd = [string](Prop $p 'roleDefinitionId'); if ($rd) { $g = RoleGuid $rd; if (-not $known.Contains($g)) { $null = $missing.Add($g) } }
        $pid_ = [string](Prop $p 'principalId')
        if ($pid_ -match $GuidPattern -and -not $principals.Contains($pid_.ToLowerInvariant())) { $principals[$pid_.ToLowerInvariant()] = [string](Prop $p 'principalType') }
    }
    foreach ($g in $missing) {
        # A custom role assigned here but defined elsewhere: read it by id.
        $null = Get-Paged $Arm "/subscriptions/$id/providers/Microsoft.Authorization/roleDefinitions/${g}?api-version=$ApiAuthorization"
    }
}

# 3. Entra roles, PIM settings and Conditional Access (tenant-wide). A refusal or missing licence is recorded and
#    shown in AzScope; it doesn't stop the collection.
$entra = 'skipped'
if (-not $SkipDirectory -and -not $SkipEntra) {
    Write-Host 'Reading Entra roles, PIM settings and Conditional Access from Microsoft Graph'
    $entra = 'read'
    $holders = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    $rolesRead = $true
    $eligibleStatus = 200; $eligibleError = ''
    foreach ($path in $EntraReads) {
        $r = Get-Paged $Graph $path
        if ($path -eq $EntraEligiblePath) { $eligibleStatus = $r.Status; $eligibleError = $r.Error }
        if ($r.Status -ne 200) {
            if ($path -in $EntraRolesPath, $EntraAssignmentsPath) { $rolesRead = $false }
            Write-Host "  $(($path -split '\?')[0]) isn't readable (status $($r.Status)); AzScope will say why."; continue
        }
        if ($path -eq $EntraRegistrationPath) { continue }   # users' registered methods: no principals to look up
        foreach ($o in $r.Items) {
            if ($path -in $EntraAssignmentsPath, $EntraEligiblePath) {
                $h = [string](Prop $o 'principalId'); if ($h -match $GuidPattern) { $null = $holders.Add($h.ToLowerInvariant()) }
            }
            $pid_ = [string](Prop $o 'principalId')
            if ($pid_ -match $GuidPattern -and -not $principals.Contains($pid_.ToLowerInvariant())) {
                $type = switch ([string](Prop (Prop $o 'principal') '@odata.type')) {
                    '#microsoft.graph.user' { 'User' } '#microsoft.graph.group' { 'Group' } '#microsoft.graph.servicePrincipal' { 'ServicePrincipal' } default { '' } }
                $principals[$pid_.ToLowerInvariant()] = $type
            }
            $users = Prop (Prop $o 'conditions') 'users'
            foreach ($pair in @(@('includeUsers', 'User'), @('excludeUsers', 'User'), @('includeGroups', 'Group'), @('excludeGroups', 'Group'))) {
                foreach ($id in @(Prop $users $pair[0])) {
                    if ([string]$id -match $GuidPattern -and -not $principals.Contains(([string]$id).ToLowerInvariant())) { $principals[([string]$id).ToLowerInvariant()] = $pair[1] }
                }
            }
        }
    }
}

# 3a. PIM eligibility the Azure CLI's token can't read: through Microsoft Graph Command Line Tools where the tenant already
#     consented to a read permission for it (no consent prompt). Read-only; nothing is activated or consented.
function Get-PagedMg([string]$Path) {
    $status = $null; $next = $Path; $items = [Collections.Generic.List[object]]::new()
    while ($next) {
        Write-Host "  Invoke-MgGraphRequest -Method GET $next"
        try {
            $text = Invoke-MgGraphRequest -Method GET -Uri "$Graph$next" -OutputType Json -ErrorAction Stop
            $r = [pscustomobject]@{ Status = 200; Text = [string]$text }
        } catch {
            $code = try { [int]$_.Exception.Response.StatusCode } catch { 0 }
            $r = [pscustomobject]@{ Status = $(if ($code) { $code } else { 403 }); Text = ([ordered]@{ error = [ordered]@{ code = 'MgGraphError'; message = [string]$_.Exception.Message } } | ConvertTo-Json -Compress) }
        }
        Save-Call 'GET' $next $r
        if ($null -eq $status) { $status = $r.Status }
        if ($r.Status -ne 200) { break }
        $doc = $r.Text | ConvertFrom-Json -Depth 100
        if (Has $doc 'value') { foreach ($v in @($doc.value)) { $items.Add($v) } }
        $link = Prop $doc '@odata.nextLink'
        $next = if ($link) { ([Uri]$link).PathAndQuery } else { $null }
    }
    [pscustomobject]@{ Status = $status; Items = $items }
}

# Eligible role holders are Entra role holders too: their audit log is read and their names looked up, as AzScope does.
function Add-PimHolders($Items) {
    foreach ($o in @($Items)) {
        $h = ([string](Prop $o 'principalId')).ToLowerInvariant()
        if ($h -notmatch $GuidPattern) { continue }
        $null = $holders.Add($h)
        if (-not $principals.Contains($h)) { $principals[$h] = '' }
    }
}

if ($entra -eq 'read' -and $eligibleStatus -in 401, 403 -and $eligibleError -notmatch '(?i)licen[cs]e|premium') {
    Write-Host 'PIM eligibility was refused to the Azure CLI sign-in (its Graph token never carries RoleEligibilitySchedule.Read.Directory).'
    $pimRead = $false
    $mgModule = Get-Module -ListAvailable Microsoft.Graph.Authentication | Select-Object -First 1
    if (-not $NoPimSignIn) {
        $me = Get-Paged $Graph "/v1.0/me?`$select=id"
        $userId = if ($me.Status -eq 200) { [string](Prop $me.Doc 'id') } else { '' }
        if ($userId -notmatch $GuidPattern) { $userId = '' }
        $granted = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $client = Get-Paged $Graph "/v1.0/servicePrincipals?`$filter=appId eq '$GraphToolsClientId'&`$select=id,appId"
        $resource = Get-Paged $Graph "/v1.0/servicePrincipals?`$filter=appId eq '$GraphAppId'&`$select=id,appId"
        $clientId = if ($client.Status -eq 200 -and $client.Items.Count -gt 0) { [string]$client.Items[0].id } else { '' }
        $resourceId = if ($resource.Status -eq 200 -and $resource.Items.Count -gt 0) { [string]$resource.Items[0].id } else { '' }
        if ($clientId) {
            $grants = Get-Paged $Graph "/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$clientId'"
            foreach ($g in @($grants.Items)) {
                if ($resourceId -and [string](Prop $g 'resourceId') -ne $resourceId) { continue }
                if ([string](Prop $g 'consentType') -ne 'AllPrincipals' -and -not ($userId -and [string](Prop $g 'principalId') -eq $userId)) { continue }
                foreach ($sc in ([string](Prop $g 'scope') -split ' ')) { if ($sc) { $null = $granted.Add($sc) } }
            }
        }
        $pimScopes = @(@($PimEligibilityScopes | Where-Object { $granted.Contains($_) } | Select-Object -First 1) + @($PimAssignmentScopes | Where-Object { $granted.Contains($_) } | Select-Object -First 1) | Where-Object { $_ } | Select-Object -Unique)
        if (@($PimEligibilityScopes | Where-Object { $granted.Contains($_) }).Count -eq 0) {
            Write-Host "  Your tenant hasn't consented to a PIM read permission for Microsoft Graph Command Line Tools, so it isn't used. The script doesn't consent."
        } elseif (-not $mgModule) {
            Write-Host '  Microsoft Graph Command Line Tools is allowed to read PIM here, but the Microsoft.Graph.Authentication module isn''t installed'
            Write-Host '  (Install-Module Microsoft.Graph.Authentication -Scope CurrentUser), so eligible roles aren''t read.'
        } else {
            Write-Host "  Connect-MgGraph -TenantId $($account.tenantId) -Scopes $($pimScopes -join ',') (Microsoft Graph Command Line Tools; already consented, read-only)"
            try {
                Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
                Connect-MgGraph -TenantId ([string]$account.tenantId) -Scopes $pimScopes -NoWelcome -ContextScope Process -ErrorAction Stop | Out-Null
                $el = Get-PagedMg $EntraEligiblePath
                if ($el.Status -eq 200) {
                    $pimRead = $true
                    $null = Get-PagedMg $EntraActivePath
                    Add-PimHolders $el.Items
                    Write-Host "  Read $($el.Items.Count) eligible Entra role assignments through Microsoft Graph Command Line Tools."
                } else { Write-Host "  Microsoft Graph Command Line Tools was refused too (status $($el.Status)); AzScope will say why." }
            } catch { Add-CollectionWarning "The Microsoft Graph Command Line Tools sign-in didn't complete: $($_.Exception.Message)" }
            finally { try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { } }
        }
    }
    if (-not $pimRead) { Write-Host '  Eligible Entra roles aren''t in this collection; AzScope will say why.' }
}

# 3c. Tenant settings (who may consent to apps, invite guests; what guests see) and apps holding high-risk Microsoft Graph
#     application permissions, with their owners. $select everywhere: no credentials or key metadata are read.
if ($entra -eq 'read') {
    Write-Host 'Reading tenant settings and apps with high-risk Microsoft Graph permissions'
    $null = Get-Paged $Graph $TenantAuthorizationPath
    $gsp = Get-Paged $Graph $TenantGraphSpPath
    if ($gsp.Status -eq 200 -and $gsp.Items.Count -gt 0) {
        $roleNames = @{}
        foreach ($role in @(Prop $gsp.Items[0] 'appRoles')) { $roleNames[([string](Prop $role 'id')).ToLowerInvariant()] = [string](Prop $role 'value') }
        $assigned = Get-Paged $Graph $TenantAssignedToTemplate.Replace('{id}', [string]$gsp.Items[0].id)
        if ($assigned.Status -eq 200) {
            $apps = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
            foreach ($a in $assigned.Items) {
                if ([string](Prop $a 'principalType') -ne 'ServicePrincipal') { continue }
                $perm = $roleNames[([string](Prop $a 'appRoleId')).ToLowerInvariant()]
                $sp = ([string](Prop $a 'principalId')).ToLowerInvariant()
                if ($perm -and $RiskyAppPermissions -contains $perm -and $sp -match $GuidPattern) { $null = $apps.Add($sp) }
            }
            foreach ($sp in @($apps | Select-Object -First $TenantMaxApps)) {
                $o = Get-Paged $Graph $TenantOwnersTemplate.Replace('{id}', $sp); if ($o.Status -ne 200) { continue }
                $s = Get-Paged $Graph $TenantSpTemplate.Replace('{id}', $sp); if ($s.Status -ne 200) { continue }
                $appId = ([string](Prop $s.Doc 'appId')).ToLowerInvariant()
                if ($appId -notmatch $GuidPattern) { continue }
                $app = Get-Paged $Graph $TenantAppTemplate.Replace('{appId}', $appId); if ($app.Status -ne 200) { continue }
                if ($app.Items.Count -gt 0) { $null = Get-Paged $Graph $TenantAppOwnersTemplate.Replace('{id}', [string]$app.Items[0].id) }
            }
        }
    }
}

$auditOk = $false
# 3b. What each Entra role holder changed, from the directory audit log. Stops at the first refusal, as AzScope does.
$auditSince = $null
if ($entra -eq 'read' -and -not $SkipAudit -and $rolesRead) {
    $auditSince = [DateTime]::SpecifyKind([DateTime]::UtcNow.Date.AddDays(-$AuditDays), [DateTimeKind]::Utc)
    $sinceText = $auditSince.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $ids = @($holders | Select-Object -First $AuditMaxPrincipals)
    Write-Host "Reading $AuditDays days of the directory audit log for $($ids.Count) Entra role holders"
    $auditOk = $true
    foreach ($id in $ids) {
        $path = $AuditPathTemplate.Replace('{id}', $id).Replace('{since}', $sinceText)
        $r = Get-Paged $Graph $path -MaxPages $AuditMaxPages -Keep @('id', 'category', 'activityDisplayName', 'activityDateTime', 'result', 'loggedByService') -KeepBulk @('additionalDetails', 'targetResources')
        if ($r.Status -ne 200) { Write-Host "  The audit log isn't readable (status $($r.Status)); AzScope will say why."; $auditOk = $false; break }
    }
}

# 4. Principals from Microsoft Graph, 15 ids a request (Graph's limit for "in")
$directory = 'skipped'
if (-not $SkipDirectory -and $principals.Count -gt 0) {
    Write-Host "Looking up $($principals.Count) principals in Microsoft Graph"
    $directory = 'read'
    $collections = [ordered]@{
        users = 'id,displayName,userPrincipalName,userType,accountEnabled'
        groups = 'id,displayName'
        servicePrincipals = 'id,displayName,appId,servicePrincipalType,accountEnabled'
    }
    $groupIds = [Collections.Generic.List[string]]::new()
    :outer foreach ($c in $collections.Keys) {
        $ids = [string[]]@($principals.Keys | Where-Object {
            $t = ([string]$principals[$_]).ToLowerInvariant()
            ($c -eq 'users' -and $t -notin 'group', 'serviceprincipal') -or ($c -eq 'groups' -and $t -notin 'user', 'serviceprincipal') -or ($c -eq 'servicePrincipals' -and $t -notin 'user', 'group')
        })
        [Array]::Sort($ids, [StringComparer]::Ordinal)
        for ($i = 0; $i -lt $ids.Count; $i += 15) {
            $batch = (@($ids[$i..([Math]::Min($i + 14, $ids.Count - 1))]) | ForEach-Object { "'$_'" }) -join ','
            $r = Get-Paged $Graph "/v1.0/${c}?`$filter=id in ($batch)&`$select=$($collections[$c])"
            if ($c -eq 'groups' -and $r.Status -eq 200) { foreach ($g in @($r.Items)) { $groupIds.Add(([string]$g.id).ToLowerInvariant()) } }
            if ($r.Status -ne 200) {
                Add-CollectionWarning "Microsoft Graph refused the directory lookup (status $($r.Status)). Principals will show by id."
                $directory = 'refused'
                break outer
            }
        }
    }
}

# 4b. Everyone inside the groups that hold a role (nested groups flattened), the same reads AzScope makes: groups
#     holding an Entra role first, so if there are more than the limit, the ones left out hold Azure roles only.
$groups = @(); $take = 0
$groupMembers = @{}   # group id -> its members as read (users and service principals), for the PIM and audit steps below
$membersOk = $false
if ($directory -eq 'read' -and $groupIds.Count -gt 0) {
    $entraHolders = if ($holders) { $holders } else { @() }
    $groups = [string[]]@($groupIds | Where-Object { $_ -match $GuidPattern } | Select-Object -Unique)
    # Groups holding an Entra role first, each part ordinal, as AzScope orders them.
    $first = [string[]]@($groups | Where-Object { $entraHolders -contains $_ }); [Array]::Sort($first, [StringComparer]::Ordinal)
    $rest = [string[]]@($groups | Where-Object { $entraHolders -notcontains $_ }); [Array]::Sort($rest, [StringComparer]::Ordinal)
    $groups = [string[]]@($first + $rest)
    $take = [Math]::Min($groups.Count, $MaxMemberGroups)
    Write-Host "Reading the members of $take group$(if ($take -ne 1) { 's' }) that hold a role"
    $membersOk = $true
    for ($i = 0; $i -lt $take; $i++) {
        $r = Get-Paged $Graph ($MembersTemplate -replace '\{id\}', $groups[$i])
        if ($r.Status -eq 404) { continue }
        if ($r.Status -ne 200) {
            Add-CollectionWarning "Microsoft Graph refused the group member read (status $($r.Status)). A role given to a group shows as the group only."
            $membersOk = $false
            break
        }
        $groupMembers[$groups[$i]] = @($r.Items)
    }
}

# 4c. PIM for Groups: who can activate a membership of each group read above. The Azure CLI's token can't ask for
#     PrivilegedEligibilitySchedule.Read.AzureADGroup, so as for PIM roles, Microsoft Graph Command Line Tools is used
#     only where the tenant already consented to it (no consent prompt). Read-only; nothing is activated or consented.
$readGroups = [string[]]@($groups | Select-Object -First $take | Where-Object { $groupMembers.ContainsKey($_) })
$eligibleBy = [ordered]@{}   # group id -> eligible principal ids (memberships only), in the order Graph listed them
function Get-EligibleIds($Items) {
    @(@($Items) | Where-Object { [string](Prop $_ 'accessId') -eq 'member' } | ForEach-Object { ([string](Prop $_ 'principalId')).ToLowerInvariant() } | Where-Object { $_ -match $GuidPattern })
}
if ($membersOk -and $readGroups.Count -gt 0) {
    Write-Host "Reading PIM for Groups eligibility for $($readGroups.Count) group$(if ($readGroups.Count -ne 1) { 's' })"
    $head = Get-Paged $Graph ($EligibleTemplate -replace '\{id\}', $readGroups[0])
    $useMg = $false
    if ($head.Status -in 401, 403 -and $head.Error -notmatch '(?i)licen[cs]e|premium' -and -not $NoPimSignIn) {
        Write-Host '  PIM for Groups was refused to the Azure CLI sign-in (its Graph token never carries PrivilegedEligibilitySchedule.Read.AzureADGroup).'
        $me = Get-Paged $Graph "/v1.0/me?`$select=id"
        $userId = if ($me.Status -eq 200) { [string](Prop $me.Doc 'id') } else { '' }
        if ($userId -notmatch $GuidPattern) { $userId = '' }
        $granted = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $client = Get-Paged $Graph "/v1.0/servicePrincipals?`$filter=appId eq '$GraphToolsClientId'&`$select=id,appId"
        $resource = Get-Paged $Graph "/v1.0/servicePrincipals?`$filter=appId eq '$GraphAppId'&`$select=id,appId"
        $clientId = if ($client.Status -eq 200 -and $client.Items.Count -gt 0) { [string]$client.Items[0].id } else { '' }
        $resourceId = if ($resource.Status -eq 200 -and $resource.Items.Count -gt 0) { [string]$resource.Items[0].id } else { '' }
        if ($clientId) {
            $grants = Get-Paged $Graph "/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$clientId'"
            foreach ($g in @($grants.Items)) {
                if ($resourceId -and [string](Prop $g 'resourceId') -ne $resourceId) { continue }
                if ([string](Prop $g 'consentType') -ne 'AllPrincipals' -and -not ($userId -and [string](Prop $g 'principalId') -eq $userId)) { continue }
                foreach ($sc in ([string](Prop $g 'scope') -split ' ')) { if ($sc) { $null = $granted.Add($sc) } }
            }
        }
        $scope = @($GroupEligibleScopes | Where-Object { $granted.Contains($_) } | Select-Object -First 1)
        $mgModule = Get-Module -ListAvailable Microsoft.Graph.Authentication | Select-Object -First 1
        if ($scope.Count -eq 0) {
            Write-Host "  Your tenant hasn't consented to $($GroupEligibleScopes[0]) for Microsoft Graph Command Line Tools, so it isn't used. The script doesn't consent."
        } elseif (-not $mgModule) {
            Write-Host '  Microsoft Graph Command Line Tools may read PIM for Groups here, but the Microsoft.Graph.Authentication module isn''t installed.'
        } else {
            Write-Host "  Connect-MgGraph -TenantId $($account.tenantId) -Scopes $($scope[0]) (Microsoft Graph Command Line Tools; already consented, read-only)"
            try {
                Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
                Connect-MgGraph -TenantId ([string]$account.tenantId) -Scopes $scope -NoWelcome -ContextScope Process -ErrorAction Stop | Out-Null
                $useMg = $true
                $head = Get-PagedMg ($EligibleTemplate -replace '\{id\}', $readGroups[0])
            } catch { Add-CollectionWarning "The Microsoft Graph Command Line Tools sign-in didn't complete: $($_.Exception.Message)"; $useMg = $false }
        }
    }
    try {
        if ($head.Status -in 200, 404) {
            $eligibleBy[$readGroups[0]] = if ($head.Status -eq 200) { Get-EligibleIds $head.Items } else { @() }
            for ($i = 1; $i -lt $readGroups.Count; $i++) {
                $path = $EligibleTemplate -replace '\{id\}', $readGroups[$i]
                $r = if ($useMg) { Get-PagedMg $path } else { Get-Paged $Graph $path }
                if ($r.Status -eq 404) { $eligibleBy[$readGroups[$i]] = @(); continue }
                if ($r.Status -ne 200) { Write-Host "  PIM for Groups was refused part way (status $($r.Status)); AzScope will say why."; break }
                $eligibleBy[$readGroups[$i]] = Get-EligibleIds $r.Items
            }
        } else { Write-Host "  PIM for Groups eligibility isn't in this collection (status $($head.Status)); AzScope will say why." }
    } finally { if ($useMg) { try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { } } }
}

# 4d. Who the eligible principals are (the same lookups by id), and the members of an eligible group not read above.
$eligibleWho = @{}   # principal id -> @{ Kind; Enabled }
$wantedEligible = [string[]]@($eligibleBy.Values | ForEach-Object { $_ } | Where-Object { $_ } | Select-Object -Unique)
if ($wantedEligible.Count -gt 0) {
    Write-Host "Looking up $($wantedEligible.Count) PIM for Groups eligible principals"
    [Array]::Sort($wantedEligible, [StringComparer]::Ordinal)
    $lookupOk = $true
    :eligible foreach ($c in 'users', 'groups', 'servicePrincipals') {
        $select = @{ users = 'id,displayName,userPrincipalName,userType,accountEnabled'; groups = 'id,displayName'; servicePrincipals = 'id,displayName,appId,servicePrincipalType,accountEnabled' }[$c]
        for ($i = 0; $i -lt $wantedEligible.Count; $i += 15) {
            $batch = (@($wantedEligible[$i..([Math]::Min($i + 14, $wantedEligible.Count - 1))]) | ForEach-Object { "'$_'" }) -join ','
            $r = Get-Paged $Graph "/v1.0/${c}?`$filter=id in ($batch)&`$select=$select"
            if ($r.Status -ne 200) { $lookupOk = $false; break eligible }
            foreach ($o in @($r.Items)) { $eligibleWho[([string]$o.id).ToLowerInvariant()] = @{ Kind = $c; Enabled = (Prop $o 'accountEnabled') } }
        }
    }
    if ($lookupOk) {
        $nested = [string[]]@($eligibleWho.Keys | Where-Object { $eligibleWho[$_].Kind -eq 'groups' -and -not $groupMembers.ContainsKey($_) })
        [Array]::Sort($nested, [StringComparer]::Ordinal)
        foreach ($g in $nested) {
            $r = Get-Paged $Graph ($MembersTemplate -replace '\{id\}', $g)
            if ($r.Status -eq 404) { $groupMembers[$g] = @(); continue }
            if ($r.Status -ne 200) { break }
            $groupMembers[$g] = @($r.Items)
        }
    } else { $eligibleWho = @{} }
}

# 4e. Least privilege: the enabled users inside (or eligible for) groups holding an Entra role use the role too, so their
#     audit log is read after the role holders' own, up to the same total, as AzScope does.
if ($auditOk -and $membersOk) {
    $done = [Collections.Generic.HashSet[string]]::new([string[]]@($holders | Select-Object -First $AuditMaxPrincipals), [StringComparer]::Ordinal)
    $people = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($g in @($groupMembers.Keys | Where-Object { $holders.Contains($_) -and $readGroups -contains $_ })) {
        foreach ($m in @($groupMembers[$g])) {
            if ([string](Prop $m '@odata.type') -ne '#microsoft.graph.user' -or (Prop $m 'accountEnabled') -eq $false) { continue }
            $id = ([string]$m.id).ToLowerInvariant(); if ($id -match $GuidPattern -and -not $done.Contains($id)) { $null = $people.Add($id) }
        }
        foreach ($e in @($(if ($eligibleBy.Contains($g)) { $eligibleBy[$g] }) | Where-Object { $_ })) {
            if (-not $eligibleWho.ContainsKey($e)) { continue }
            $who = $eligibleWho[$e]
            $ids = if ($who.Kind -eq 'users') { if ($who.Enabled -ne $false) { @($e) } else { @() } }
                elseif ($who.Kind -eq 'groups') { @(@($groupMembers[$e]) | Where-Object { [string](Prop $_ '@odata.type') -eq '#microsoft.graph.user' -and (Prop $_ 'accountEnabled') -ne $false } | ForEach-Object { ([string]$_.id).ToLowerInvariant() }) }
                else { @() }
            foreach ($id in $ids) { if ($id -match $GuidPattern -and -not $done.Contains($id)) { $null = $people.Add($id) } }
        }
    }
    $ids = @($people | Select-Object -First ([Math]::Max(0, $AuditMaxPrincipals - $done.Count)))
    if ($ids.Count -gt 0) {
        Write-Host "Reading the directory audit log for $($ids.Count) people inside groups that hold an Entra role"
        foreach ($id in $ids) {
            $path = $AuditPathTemplate.Replace('{id}', $id).Replace('{since}', $sinceText)
            $r = Get-Paged $Graph $path -MaxPages $AuditMaxPages -Keep @('id', 'category', 'activityDisplayName', 'activityDateTime', 'result', 'loggedByService') -KeepBulk @('additionalDetails', 'targetResources')
            if ($r.Status -ne 200) { Write-Host "  The audit log isn't readable (status $($r.Status)); AzScope will say why."; break }
        }
    }
}

# 5. Manifest and zip
$manifest = [ordered]@{
    format = 1
    module = 'access'
    tool = 'AzScope offline collection'
    generatedBy = '__TOOL_VERSION__'
    collectedAt = (Get-Date).ToUniversalTime().ToString('o')
    user = [string]$account.user.name
    tenantId = [string]$account.tenantId
    azCliVersion = [string]$azVersion
    subscription = $Subscription
    subscriptions = @($Subscriptions)
    tenantOnly = [bool]$TenantOnly
    resources = $(if ($SkipResources -or $TenantOnly) { 'skipped' } else { 'read' })
    denyAssignments = 'read'
    managementGroup = $(if ($ManagementGroup) { $ManagementGroup } else { $null })
    directory = $directory
    entra = $entra
    auditDays = $AuditDays
    auditSince = $(if ($auditSince) { $auditSince.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null })
    warnings = @($script:Warnings)
    calls = $script:Calls
}
[IO.File]::WriteAllText((Join-Path $OutDir 'manifest.json'), ($manifest | ConvertTo-Json -Depth 10), $Utf8)
$zip = "$OutDir.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $zip
Write-Host ''
Write-Host "Done: $($script:Calls.Count) reads, $($sorted.Count) subscriptions, $($principals.Count) principals."
if ($script:Warnings.Count -gt 0) { Write-Warning "The collection is incomplete ($($script:Warnings.Count) problem(s) above). AzScope shows them on the imported snapshot." }
Write-Host "The zip holds role assignments and people's names (no secrets). Keep it as safe as a snapshot, and delete it and $OutDir once imported."
Write-Host "Open $zip in AzScope (Import offline collection), or run: azs identity import --in `"$zip`" --out name.identity.json"
