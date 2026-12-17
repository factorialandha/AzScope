#Requires -Version 7.2
<#
Read-only. Makes no changes. Lists every az command it runs.

AzScope offline collection: network module (__MODULE__), from AzScope __TOOL_VERSION__ on __GENERATED_AT__.

It runs on its own: AzScope doesn't need to be installed where you run it. You need only PowerShell 7 and the
Azure CLI. Examples:
  ./collect-network.ps1                                       every subscription the Azure CLI can see
  ./collect-network.ps1 -Subscription <subscription id>       one subscription; nothing else is listed
  ./collect-network.ps1 -Subscriptions <id>,<id>              these subscriptions
  ./collect-network.ps1 -FollowReferences                     also read peered VNets, parent firewall policies and
                                                              IP groups outside the scope, by id
  ./collect-network.ps1 -EffectiveState                       also read effective routes, NSG rules, BGP routes and Network Manager admin rules
  ./collect-network.ps1 -OutDir <folder>                      where to write it (a zip of the same name is made)

Run this in your own tenant (Azure Cloud Shell in PowerShell mode, or PowerShell 7 with the Azure CLI signed in
through az login). It reads your network configuration with the Azure CLI and writes a zip that you open in
AzScope with "Import offline collection" (or: azscope import --in <zip>). AzScope itself never connects
to your tenant.

It is read-only. It runs only:
  az account show, az version                       who is signed in, and the CLI version
  az rest --method get                              ARM reads (subscriptions, permissions, firewall policy rule
                                                    groups, virtual hub connections, PaaS firewall rules,
                                                    web app access restrictions (config/web only, never
                                                    app settings) of apps and deployment slots, Front Door
                                                    endpoints, routes, custom domains, security policies and origins,
                                                    referenced resources)
  az rest --method post  .../Microsoft.ResourceGraph/resources      Resource Graph queries (reads): network resources, and
                                                    Defender for Cloud recommendations in big tenants
__EFFECTIVE_DOC__
It never reads VPN shared keys, secrets or certificates, and it changes nothing in Azure. Read it before you run it.

Scope when run with no options: __SCOPE_DOC__
#>
param(
    # Where to write the collection. A zip of the same name is made next to it.
    [string]$OutDir = (Join-Path (Get-Location) ("azscope-collection-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    # One subscription id. Nothing outside it is listed or read (except references, with -FollowReferences).
    [string]$Subscription = '__SUBSCRIPTION__',
    # Several subscription ids. Empty, with no single one, means every subscription the Azure CLI can see.
    [string[]]$Subscriptions = @(__SUBSCRIPTIONS__),
    # Effective routes and NSG rules (one running-VM NIC per subnet), BGP-learned routes per gateway and
    # Network Manager security admin rules per VNet.
    # Needs the Network Effective State Reader role, or Network Contributor.
    [switch]$EffectiveState = $__EFFECTIVE__,
    # Read resources outside the scope that something in it points at, by id.
    [switch]$FollowReferences = $__FOLLOW__,
    # From this many subscriptions, Defender for Cloud recommendations are read with one Resource Graph query
    # instead of one assessment list per subscription.
    [int]$DefenderGraphFrom = __DEFENDER_GRAPH_FROM__
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
$PSNativeCommandUseErrorActionPreference = $false   # az failures are read from its exit code

# ---- Fixed settings (the options above are the parameters) ----
$Guid = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
$Subscription = $Subscription.Trim()
$Subscriptions = @($Subscriptions | ForEach-Object { ([string]$_) -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
if ($Subscription -and $Subscription -notmatch $Guid) { throw "`"$Subscription`" is not a subscription id. Use the subscription GUID (az account show --query id -o tsv)." }
foreach ($s in $Subscriptions) { if ($s -notmatch $Guid) { throw "`"$s`" is not a subscription id." } }
if ($Subscription -and $Subscriptions.Count -gt 0) { throw 'Give -Subscription or -Subscriptions, not both.' }
$Effective = $EffectiveState.IsPresent
$Follow = $FollowReferences.IsPresent
$ApiNetwork = '__API_NETWORK__'
$ApiGraph = '__API_GRAPH__'
$ApiResources = '__API_RESOURCES__'
$ApiAuthorization = '__API_AUTHORIZATION__'
$ApiSql = '__API_SQL__'
$ApiPostgreSql = '__API_POSTGRESQL__'
$ApiMySql = '__API_MYSQL__'
$ApiMessaging = '__API_MESSAGING__'
$ApiWeb = '__API_WEB__'
$ApiCdn = '__API_CDN__'
$ApiCdnRoutes = '__API_CDN_ROUTES__'
$ApiDns = '__API_DNS__'
$GraphQuery = @'
__GRAPH_QUERY__
'@.Trim()
$DefenderGraphQuery = @'
__DEFENDER_GRAPH_QUERY__
'@.Trim()

$Arm = 'https://management.azure.com'
$Utf8 = [Text.UTF8Encoding]::new($false)
$env:PYTHONIOENCODING = 'utf-8'
[Console]::OutputEncoding = $Utf8

if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw 'The Azure CLI (az) was not found. Install it, or run this in Azure Cloud Shell.' }
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir 'calls') | Out-Null
$script:Calls = [Collections.Generic.List[object]]::new()

function Get-Status([string]$Text) {
    switch -Regex ($Text) {
        'Forbidden|AuthorizationFailed|LinkedAuthorizationFailed' { return 403 }
        'Not Found|NotFound|ResourceNotFound|SubscriptionNotFound' { return 404 }
        'Unauthorized|InvalidAuthenticationToken|ExpiredAuthenticationToken' { return 401 }
        'Too Many Requests|TooManyRequests|throttl' { return 429 }
        'Bad Request|BadRequest|InvalidRequest' { return 400 }
        'Conflict' { return 409 }
        default { return 500 }
    }
}

# Anything that made the collection incomplete. It goes in the manifest, and the import shows it on the snapshot.
$script:Warnings = [Collections.Generic.List[string]]::new()
function Add-CollectionWarning([string]$Message) { Write-Warning $Message; $script:Warnings.Add($Message) }

# On Windows the Azure CLI is az.cmd, a batch file, and cmd.exe would read an unquoted & in a URL (before
# $skiptoken, say) as "run another command", cutting the URL short. Such arguments go in double quotes, as the
# Azure CLI documents for PowerShell; az itself never sees the quotes.
$AzIsBatch = $IsWindows -and ((Get-Command az -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Extension -in '.cmd', '.bat')
if ($AzIsBatch) { $PSNativeCommandArgumentPassing = 'Windows' }   # batch files get their arguments as written
function Protect-AzArg([string]$Value) {
    if ($AzIsBatch -and $Value -match '[&|<>^()%!]' -and -not $Value.StartsWith('"')) { return '"' + $Value + '"' }
    $Value
}

# Runs one az command. Returns the status (200 when az succeeded) and the JSON text (the response, or the error).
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

# Records one call: the response goes in its own file, and the index says which request it answers.
function Save-Call([string]$Method, [string]$Path, $Result, [string]$Query = $null) {
    $file = 'calls/{0:D5}.json' -f ($script:Calls.Count + 1)
    $text = $Result.Text
    if ($text -match '"sharedKey"') {
        # Belt and braces: never write a VPN shared key, even if a response carried one.
        $text = ($text -replace '"sharedKey"\s*:\s*"(?:[^"\\]|\\.)*"', '"sharedKey":null')
    }
    [IO.File]::WriteAllText((Join-Path $OutDir $file), $text, $Utf8)
    $call = [ordered]@{ method = $Method; path = $Path; status = $Result.Status; file = $file }
    if ($Query) { $call.query = $Query }
    $script:Calls.Add($call)
}

function Has([object]$o, [string]$name) { $null -ne $o -and $o -isnot [string] -and $null -ne $o.PSObject.Properties[$name] }
function Prop([object]$o, [string]$name) { if (Has $o $name) { $o.$name } else { $null } }
function RefId([object]$o, [string]$name) { $r = Prop $o $name; if (Has $r 'id') { [string]$r.id } else { $null } }

# GET, following nextLink. Every page is recorded under the path that was asked for. -Shape, when given, turns
# each page into what is kept (it must keep nextLink), so a list can be cut down to what AzScope reads.
function Get-Arm([string]$Path, [scriptblock]$Shape = $null) {
    $items = [Collections.Generic.List[object]]::new()
    $status = $null; $doc = $null
    $next = $Path
    $page = 0
    while ($next) {
        $page++
        $r = Invoke-Az @('rest', '--method', 'get', '--url', "$Arm$next")
        if ($Shape -and $r.Status -eq 200) { $r.Text = (& $Shape ($r.Text | ConvertFrom-Json -Depth 100)) | ConvertTo-Json -Depth 20 -Compress }
        Save-Call 'GET' $next $r
        if ($null -eq $status) { $status = $r.Status }
        if ($r.Status -ne 200) {
            # A later page that fails would otherwise look like a short list.
            if ($page -gt 1) { Add-CollectionWarning "Page $page of $Path couldn't be read (status $($r.Status)), so that list is incomplete: $(($r.Text | ConvertFrom-Json -Depth 20 -ErrorAction SilentlyContinue).error.message)" }
            break
        }
        $doc = $r.Text | ConvertFrom-Json -Depth 100
        if (Has $doc 'value') { foreach ($v in @($doc.value)) { $items.Add($v) } }
        $link = Prop $doc 'nextLink'
        $next = if ($link) { ([Uri]$link).PathAndQuery } else { $null }
    }
    [pscustomobject]@{ Status = $status; Items = $items; Doc = $doc }
}

# POST actions that Azure runs as long-running operations: az waits for the result.
function Invoke-Action([string]$Path, [string[]]$AzArgs, [string]$What) {
    Write-Host "  $What"
    $r = Invoke-Az $AzArgs
    if ($r.Status -eq 200 -and $r.Text.TrimStart().StartsWith('[')) { $r.Text = '{"value":' + $r.Text + '}' }
    Save-Call 'POST' $Path $r
    $r.Status
}

Write-Host '  az account show'
$account = (& az account show -o json --only-show-errors) | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or -not $account) { throw 'Not signed in to the Azure CLI. Run az login first.' }
Write-Host '  az version'
$azVersion = try { ((& az version -o json --only-show-errors) | ConvertFrom-Json).'azure-cli' } catch { '' }
Write-Host "Signed in as $($account.user.name) in tenant $($account.tenantId)"

# 1. Scope
$subIds = @()
if ($Subscription) {
    Write-Host "Reading subscription $Subscription"
    $s = Get-Arm "/subscriptions/${Subscription}?api-version=$ApiResources"
    if ($s.Status -ne 200) { throw "Can't read subscription $Subscription (status $($s.Status)). Check the id and your access." }
    $subIds = @($Subscription.ToLowerInvariant())
} else {
    Write-Host 'Listing tenants and subscriptions'
    $null = Get-Arm "/tenants?api-version=$ApiResources"
    $list = Get-Arm "/subscriptions?api-version=$ApiResources"
    $subIds = @($list.Items | ForEach-Object { ([string]$_.subscriptionId).ToLowerInvariant() } |
        Where-Object { $Subscriptions.Count -eq 0 -or $Subscriptions -contains $_ } | Select-Object -Unique)
}
if ($subIds.Count -eq 0) { Write-Warning 'No subscriptions are visible. If your Reader role is PIM-eligible, activate it and run this again.' }

# 2. Permissions per subscription (tells AzScope what you could read)
foreach ($id in $subIds) {
    Write-Host "Checking permissions on $id"
    $null = Get-Arm "/subscriptions/$id/providers/Microsoft.Authorization/permissions?api-version=$ApiAuthorization"
}

# Runs one Resource Graph query over every subscription in scope, 1,000 rows a page. Returns the rows, or $null if a page failed.
function Invoke-Graph([string]$Query, [string]$What, [string]$Kind = $null) {
    $found = [Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $subIds.Count; $i += 1000) {
        $batch = @($subIds[$i..([Math]::Min($i + 999, $subIds.Count - 1))])
        $skip = $null
        do {
            $body = [ordered]@{ subscriptions = $batch; query = $Query; options = [ordered]@{ '$top' = 1000; '$skipToken' = $skip; resultFormat = 'objectArray' } }
            $bodyFile = [IO.Path]::GetTempFileName()
            [IO.File]::WriteAllText($bodyFile, ($body | ConvertTo-Json -Depth 10 -Compress), $Utf8)
            try { $r = Invoke-Az @('rest', '--method', 'post', '--url', "$Arm/providers/Microsoft.ResourceGraph/resources?api-version=$ApiGraph", '--body', "@$bodyFile") }
            finally { Remove-Item $bodyFile -ErrorAction SilentlyContinue }
            Save-Call 'POST' "/providers/Microsoft.ResourceGraph/resources?api-version=$ApiGraph" $r $Kind
            if ($r.Status -ne 200) { return [pscustomobject]@{ Rows = $null; Status = $r.Status } }
            $page = $r.Text | ConvertFrom-Json -Depth 100
            foreach ($row in @($page.data)) { $found.Add($row) }
            $skip = Prop $page '$skipToken'
            Write-Host "Resource Graph: $($found.Count) $What"
        } while ($skip)
    }
    [pscustomobject]@{ Rows = $found; Status = 200 }
}

# 3. Resource Graph: every network resource in scope
$graph = Invoke-Graph $GraphQuery 'resources'
$rows = if ($null -ne $graph.Rows) { $graph.Rows } else { [Collections.Generic.List[object]]::new() }
if ($null -eq $graph.Rows) { Add-CollectionWarning "The Resource Graph query failed (status $($graph.Status)), so resources are missing from the collection." }
function RowsOf([string]$type) { @($rows | Where-Object { ([string]$_.type) -ieq $type }) }

# 4. Detail Resource Graph doesn't hold: firewall policy rule collection groups, virtual hub connections
$ruleGroups = [Collections.Generic.List[object]]::new()
foreach ($pol in RowsOf 'microsoft.network/firewallpolicies') {
    Write-Host "Reading rules of firewall policy $($pol.name)"
    $g = Get-Arm "$($pol.id)/ruleCollectionGroups?api-version=$ApiNetwork"
    foreach ($x in $g.Items) { $ruleGroups.Add($x) }
}
$routeServerPeers = [Collections.Generic.List[object]]::new()
foreach ($hub in RowsOf 'microsoft.network/virtualhubs') {
    $hp = Prop $hub 'properties'
    if (-not (RefId $hp 'virtualWan') -and -not [string](Prop $hp 'addressPrefix') -and @(Prop $hp 'virtualRouterIps').Count -gt 0) {
        # A Route Server: its BGP peers (the NVAs that inject routes), not hub connections.
        Write-Host "Reading BGP peers of Route Server $($hub.name)"
        $b = Get-Arm "$($hub.id)/bgpConnections?api-version=$ApiNetwork"
        foreach ($x in $b.Items) { $routeServerPeers.Add([pscustomobject]@{ Id = [string]$x.id; Name = [string]$x.name; Hub = [string]$hub.name; Sub = ([string]$hub.subscriptionId).ToLowerInvariant() }) }
        continue
    }
    Write-Host "Reading connections of virtual hub $($hub.name)"
    $null = Get-Arm "$($hub.id)/hubVirtualNetworkConnections?api-version=$ApiNetwork"
    $null = Get-Arm "$($hub.id)/routingIntent?api-version=$ApiNetwork"
}

# PaaS firewall rules that Resource Graph doesn't hold: SQL-style firewallRules, and Service Bus and Event Hubs network
# rule sets. Only where the public endpoint is on. Rules are addresses; no keys or connection strings are read.
foreach ($row in $rows) {
    $t = ([string]$row.type).ToLowerInvariant()
    $p = Prop $row 'properties'
    $pna = [string](Prop $p 'publicNetworkAccess')
    $net = Prop $p 'network'
    if ($t -in 'microsoft.dbforpostgresql/flexibleservers', 'microsoft.dbformysql/flexibleservers') {
        if (Prop $net 'publicNetworkAccess') { $pna = [string](Prop $net 'publicNetworkAccess') }
        if (Prop $net 'delegatedSubnetResourceId') { continue }
    }
    if ($pna -ieq 'Disabled' -or $pna -ieq 'SecuredByPerimeter') { continue }
    $path = switch ($t) {
        'microsoft.sql/servers' { "$($row.id)/firewallRules?api-version=$ApiSql" }
        'microsoft.dbforpostgresql/flexibleservers' { "$($row.id)/firewallRules?api-version=$ApiPostgreSql" }
        'microsoft.dbformysql/flexibleservers' { "$($row.id)/firewallRules?api-version=$ApiMySql" }
        { $_ -in 'microsoft.servicebus/namespaces', 'microsoft.eventhub/namespaces' } { "$($row.id)/networkRuleSets/default?api-version=$ApiMessaging" }
        default { $null }
    }
    if (-not $path) { continue }
    Write-Host "Reading firewall rules of $($row.name)"
    $null = Get-Arm $path
}

# Web entry points: App Service access restrictions (config/web, never app settings or connection strings) where public
# access is on, and Front Door Standard/Premium endpoints, security policies and origins.
# Skipped, as in the app: public access off; unset with a private endpoint (which turns it off); or an app in an internal
# (ILB) App Service Environment, whose entry point is always inside the VNet.
$ilbAse = @(RowsOf 'microsoft.web/hostingenvironments' | Where-Object {
    $mode = [string](Prop (Prop $_ 'properties') 'internalLoadBalancingMode'); $mode -and $mode -ine 'None' } | ForEach-Object { ([string]$_.id).ToLowerInvariant() })
# Deployment slots are apps of their own, with their own access restrictions and private endpoints: read them the same way.
# A slot's private endpoint is made on its production site with group id sites-<slot>, so it is listed there: it counts for
# the slot, not for the site.
function SlotOfConnection($c) {
    foreach ($g in @(Prop (Prop $c 'properties') 'groupIds')) {
        if ($g -and ([string]$g) -like 'sites-?*') { return ([string]$g).Substring(6) }
    }
    $null
}
$slotEndpoints = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($site in RowsOf 'microsoft.web/sites') {
    foreach ($c in @(Prop (Prop $site 'properties') 'privateEndpointConnections').Where({ $_ })) {
        $slot = SlotOfConnection $c
        if ($slot) { $null = $slotEndpoints.Add("$($site.id)/slots/$slot") }
    }
}
foreach ($site in @(RowsOf 'microsoft.web/sites') + @(RowsOf 'microsoft.web/sites/slots')) {
    $sp = Prop $site 'properties'
    $sitePna = [string](Prop $sp 'publicNetworkAccess')
    if ($sitePna -ieq 'Disabled') { continue }
    $own = @(@(Prop $sp 'privateEndpointConnections').Where({ $_ }) | Where-Object { -not (SlotOfConnection $_) }).Count
    if ($slotEndpoints.Contains([string]$site.id)) { $own++ }
    if (-not $sitePna -and $own -gt 0) { continue }
    $ase = [string](Prop (Prop $sp 'hostingEnvironmentProfile') 'id')
    if ($ase -and $ilbAse -contains $ase.ToLowerInvariant()) { continue }
    Write-Host "Reading access restrictions of $($site.name)"
    $null = Get-Arm "$($site.id)/config/web?api-version=$ApiWeb"
}
foreach ($fd in RowsOf 'microsoft.cdn/profiles') {
    if (-not ([string](Prop (Prop $fd 'sku') 'name') -like '*AzureFrontDoor')) { continue }
    Write-Host "Reading Front Door $($fd.name)"
    $endpoints = Get-Arm "$($fd.id)/afdEndpoints?api-version=$ApiCdn"
    # Security policies at the version that says route and profile scope, custom domains and each endpoint's routes:
    # which WAF policy applies to which domain and route.
    $null = Get-Arm "$($fd.id)/securityPolicies?api-version=$ApiCdnRoutes"
    $groups = Get-Arm "$($fd.id)/originGroups?api-version=$ApiCdn"
    foreach ($og in $groups.Items) { $null = Get-Arm "$($og.id)/origins?api-version=$ApiCdn" }
    $null = Get-Arm "$($fd.id)/customDomains?api-version=$ApiCdnRoutes"
    foreach ($ep in $endpoints.Items) { if ($ep.id) { $null = Get-Arm "$($ep.id)/routes?api-version=$ApiCdnRoutes" } }
}

# DNS Private Resolver: inbound endpoint IPs, and each forwarding ruleset's rules and linked VNets
foreach ($res in RowsOf 'microsoft.network/dnsresolvers') {
    Write-Host "Reading DNS resolver $($res.name)"
    $null = Get-Arm "$($res.id)/inboundEndpoints?api-version=$ApiDns"
}
foreach ($rs in RowsOf 'microsoft.network/dnsforwardingrulesets') {
    Write-Host "Reading DNS forwarding ruleset $($rs.name)"
    $null = Get-Arm "$($rs.id)/forwardingRules?api-version=$ApiDns"
    $null = Get-Arm "$($rs.id)/virtualNetworkLinks?api-version=$ApiDns"
}

# Azure Policy: the latest compliance summary for network resources and the assignments that apply, per subscription
$PolicySummaryTemplate = '__POLICY_SUMMARY_TEMPLATE__'
$PolicyAssignmentsTemplate = '__POLICY_ASSIGNMENTS_TEMPLATE__'
$PolicySetTemplate = '__POLICY_SET_TEMPLATE__'
$policySets = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($id in $subIds) {
    $summaryPath = $PolicySummaryTemplate -replace '\{id\}', $id
    $null = Invoke-Action $summaryPath @('rest', '--method', 'post', '--url', "$Arm$summaryPath", '--body', '{}') "Azure Policy compliance in $id"
    $assignments = Get-Arm ($PolicyAssignmentsTemplate -replace '\{id\}', $id)
    # Initiatives: their member definitions say which guardrails they back
    foreach ($a in $assignments.Items) {
        $def = "$((Prop (Prop $a 'properties') 'policyDefinitionId'))"
        if ($def -match '/policySetDefinitions/' -and $policySets.Add($def)) { $null = Get-Arm ($PolicySetTemplate -replace '\{id\}', $def) }
    }
}

# Defender for Cloud: open recommendations (unhealthy assessments), shown next to exposure. A big tenant asks Resource
# Graph once; otherwise (or if that fails) each subscription's assessment list is read. Only what AzScope uses
# is kept: the unhealthy assessments' name, severity and resource, not their descriptions and remediation text.
$DefenderTemplate = '__DEFENDER_TEMPLATE__'
$defenderSubs = $subIds
if ($subIds.Count -gt 0 -and $subIds.Count -ge $DefenderGraphFrom) {
    Write-Host "Reading Defender for Cloud recommendations from Resource Graph ($($subIds.Count) subscriptions)"
    $mdc = Invoke-Graph $DefenderGraphQuery 'Defender recommendations' 'defender'
    if ($null -ne $mdc.Rows) { $defenderSubs = @() }
    else { Write-Warning "Resource Graph couldn't list Defender for Cloud recommendations (status $($mdc.Status)); reading them per subscription." }
}
$TrimAssessments = {
    param($doc)
    $kept = @(foreach ($a in @(Prop $doc 'value')) {
        $p = Prop $a 'properties'
        if ("$(Prop (Prop $p 'status') 'code')" -ne 'Unhealthy') { continue }
        $d = Prop $p 'resourceDetails'; $m = Prop $p 'metadata'
        [ordered]@{
            id = Prop $a 'id'
            properties = [ordered]@{
                displayName = Prop $p 'displayName'
                status = [ordered]@{ code = 'Unhealthy' }
                resourceDetails = [ordered]@{ Source = Prop $d 'Source'; Id = $(if (Prop $d 'Id') { Prop $d 'Id' } else { Prop $d 'ResourceId' }) }   # property names are case-blind here
                metadata = [ordered]@{ displayName = Prop $m 'displayName'; severity = Prop $m 'severity' }
            }
        }
    })
    $out = [ordered]@{ value = $kept }
    if (Prop $doc 'nextLink') { $out.nextLink = $doc.nextLink }
    $out
}
foreach ($id in $defenderSubs) {
    Write-Host "Reading Defender for Cloud recommendations in $id"
    $null = Get-Arm ($DefenderTemplate -replace '\{id\}', $id) $TrimAssessments
}

# Why a reference outside the scope couldn't be read, and the read it needs. Shown while collecting; the import says the same.
function Get-ReferenceProblem([string]$Id, $Status) {
    $parts = $Id.Trim('/') -split '/'
    $p = [Array]::LastIndexOf([string[]]@($parts | ForEach-Object { $_.ToLowerInvariant() }), 'providers')
    $action = if ($p -ge 0 -and $p + 2 -lt $parts.Count) { (@($parts[$p + 1]) + @(for ($k = $p + 2; $k -lt $parts.Count; $k += 2) { $parts[$k] })) -join '/' } else { '*' }
    $why = switch ($Status) {
        403 { "no read access (it needs $action/read, for example the Reader role on it or its subscription)" }
        401 { 'it is in another tenant than the one the Azure CLI is signed in to, or the sign-in was refused' }
        404 { 'it was not found' }
        default { "status $Status" }
    }
    "Couldn't read the out-of-scope reference $Id`: $why. The collection carries on without it."
}

# 5. Optional: resources outside the scope that something in it points at, read by id (two rounds, as a live scan does)
if ($Follow) {
    $known = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $rows) { $null = $known.Add([string]$r.id) }
    $pool = [Collections.Generic.List[object]]::new(); foreach ($r in $rows) { $pool.Add($r) }
    $groups = [Collections.Generic.List[object]]::new(); foreach ($g in $ruleGroups) { $groups.Add($g) }
    for ($round = 0; $round -lt 2; $round++) {
        $refs = [Collections.Generic.List[string]]::new()
        foreach ($r in $pool) {
            $p = Prop $r 'properties'; $t = ([string](Prop $r 'type')).ToLowerInvariant()
            switch ($t) {
                'microsoft.network/virtualnetworks' {
                    foreach ($peer in @(Prop $p 'virtualNetworkPeerings')) { $refs.Add((RefId (Prop $peer 'properties') 'remoteVirtualNetwork')) }
                    foreach ($sn in @(Prop $p 'subnets')) { $sp = Prop $sn 'properties'; foreach ($n in 'networkSecurityGroup', 'routeTable', 'natGateway') { $refs.Add((RefId $sp $n)) } }
                }
                'microsoft.network/firewallpolicies' { $refs.Add((RefId $p 'basePolicy')) }
                'microsoft.network/azurefirewalls' { $refs.Add((RefId $p 'firewallPolicy')) }
                'microsoft.network/connections' { $refs.Add((RefId $p 'peer')); $refs.Add((RefId $p 'localNetworkGateway2')) }
            }
        }
        foreach ($g in $groups) {
            foreach ($c in @(Prop (Prop $g 'properties') 'ruleCollections')) {
                foreach ($rule in @(Prop $c 'rules')) { foreach ($ig in @(Prop $rule 'sourceIpGroups') + @(Prop $rule 'destinationIpGroups')) { if ($ig) { $refs.Add([string]$ig) } } }
            }
        }
        $todo = @($refs | Where-Object { $_ -and -not $known.Contains($_) } | Select-Object -Unique)
        if ($todo.Count -eq 0) { break }
        foreach ($id in $todo) {
            $null = $known.Add($id)
            Write-Host "Following reference $id"
            $res = Get-Arm "${id}?api-version=$ApiNetwork"
            if ($res.Status -ne 200) {
                # Never fatal: the refusal is recorded, and the import marks the reference not readable and names it in a scan warning.
                Write-Warning (Get-ReferenceProblem $id $res.Status)
                continue
            }
            $obj = $res.Doc
            if (-not (Has $obj 'type')) { $obj | Add-Member -NotePropertyName type -NotePropertyValue ('microsoft.network/' + ($id -split '/')[-2]) }
            $pool.Add($obj)
            if ($id -match '/firewallPolicies/') {
                $g = Get-Arm "$id/ruleCollectionGroups?api-version=$ApiNetwork"
                foreach ($x in $g.Items) { $groups.Add($x) }
            }
        }
    }
}

# 6. Optional: effective routes and NSG rules on one running-VM NIC per subnet, and BGP-learned routes per gateway
if ($Effective) {
    Write-Host 'Reading effective state (needs the Network Effective State Reader role or similar)'
    $routesDenied = @{}; $nsgDenied = @{}
    $nics = foreach ($n in RowsOf 'microsoft.network/networkinterfaces') {
        $p = Prop $n 'properties'
        $vm = RefId $p 'virtualMachine'
        $subnet = @(Prop $p 'ipConfigurations' | ForEach-Object { RefId (Prop $_ 'properties') 'subnet' } | Where-Object { $_ })[0]
        if ($vm -and $subnet) { [pscustomobject]@{ Id = [string]$n.id; Name = [string]$n.name; Subnet = $subnet.ToLowerInvariant(); Sub = ([string]$n.subscriptionId).ToLowerInvariant() } }
    }
    foreach ($grp in @($nics | Group-Object Subnet)) {
        $members = @($grp.Group); $names = [string[]]@($members | ForEach-Object Name)
        [Array]::Sort($names, [object[]]$members, [StringComparer]::OrdinalIgnoreCase)
        $nic = $members[0]
        if (-not $routesDenied.ContainsKey($nic.Sub)) {
            $st = Invoke-Action "$($nic.Id)/effectiveRouteTable?api-version=$ApiNetwork" @('network', 'nic', 'show-effective-route-table', '--ids', $nic.Id) "Effective routes for $($nic.Name)"
            if ($st -eq 403) { $routesDenied[$nic.Sub] = $true }
        }
        if (-not $nsgDenied.ContainsKey($nic.Sub)) {
            $st = Invoke-Action "$($nic.Id)/effectiveNetworkSecurityGroups?api-version=$ApiNetwork" @('network', 'nic', 'list-effective-nsg', '--ids', $nic.Id) "Effective NSG rules for $($nic.Name)"
            if ($st -eq 403) { $nsgDenied[$nic.Sub] = $true }
        }
    }
    foreach ($gw in RowsOf 'microsoft.network/virtualnetworkgateways') {
        if ($routesDenied.ContainsKey(([string]$gw.subscriptionId).ToLowerInvariant())) { continue }
        $null = Invoke-Action "$($gw.id)/getLearnedRoutes?api-version=$ApiNetwork" @('network', 'vnet-gateway', 'list-learned-routes', '--ids', [string]$gw.id) "BGP learned routes for $($gw.name) (can take a minute)"
    }
    foreach ($peer in $routeServerPeers) {
        if ($routesDenied.ContainsKey($peer.Sub)) { continue }
        $null = Invoke-Action "$($peer.Id)/learnedRoutes?api-version=$ApiNetwork" @('network', 'routeserver', 'peering', 'list-learned-routes', '--ids', $peer.Id) "Routes $($peer.Hub) learned from $($peer.Name) (can take a minute)"
    }
    # Azure Virtual Network Manager security admin rules in effect on each VNet (evaluated before NSGs).
    $adminDenied = @{}
    foreach ($v in RowsOf 'microsoft.network/virtualnetworks') {
        $sub = ([string]$v.subscriptionId).ToLowerInvariant()
        if ($adminDenied.ContainsKey($sub)) { continue }
        $adminPath = [string]$v.id + "/listNetworkManagerEffectiveSecurityAdminRules?api-version=$ApiNetwork"
        $st = Invoke-Action $adminPath @('rest', '--method', 'post', '--url', "$Arm$adminPath", '--body', '{}') "Network Manager admin rules for $($v.name)"
        if ($st -eq 403) { $adminDenied[$sub] = $true }
    }
}

# 7. Manifest and zip
$manifest = [ordered]@{
    format = 1
    tool = 'AzScope offline collection'
    module = '__MODULE__'
    generatedBy = '__TOOL_VERSION__'
    collectedAt = (Get-Date).ToUniversalTime().ToString('o')
    user = [string]$account.user.name
    tenantId = [string]$account.tenantId
    azCliVersion = [string]$azVersion
    subscription = $Subscription.ToLowerInvariant()
    subscriptions = @($Subscriptions)
    effectiveState = $Effective
    followReferences = $Follow
    paas = $true
    entryPoints = $true
    frontDoorRoutes = $true
    flowLogs = $true
    policies = $true
    defender = $true
    defenderGraphFrom = $DefenderGraphFrom
    adminRules = $Effective
    warnings = @($script:Warnings)
    calls = $script:Calls
}
[IO.File]::WriteAllText((Join-Path $OutDir 'manifest.json'), ($manifest | ConvertTo-Json -Depth 10), $Utf8)
$zip = "$OutDir.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $zip
Write-Host ''
Write-Host "Done: $($script:Calls.Count) reads, $($rows.Count) resources."
if ($script:Warnings.Count -gt 0) { Write-Warning "The collection is incomplete ($($script:Warnings.Count) problem(s) above). AzScope shows them on the imported snapshot." }
Write-Host "The zip holds your network configuration (names and addresses, no secrets). Keep it as safe as a snapshot, and delete it and $OutDir once imported."
Write-Host "Open $zip in AzScope (Import offline collection), or run: azscope import --in `"$zip`" --out snapshot.json"
