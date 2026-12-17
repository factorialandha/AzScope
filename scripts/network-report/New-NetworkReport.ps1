#Requires -Version 7.2
<#
Read-only. Makes no changes to Azure.

AzScope network report, without AzScope installed. It reads your Azure network configuration with the
Azure CLI and writes the same single-page interactive HTML report the app exports: the flow diagram, egress paths,
findings, firewall rules and scope, in one self-contained file that opens offline in any browser.

This folder holds:
  New-NetworkReport.ps1      this script
  collect-network.ps1        the read-only collection (the same script every release publishes on its own)
  Render-NetworkReport.ps1   turns a collection zip into the HTML report
  lib\                       AzScope's analysis engine (AzScope.Core.dll, signed) and the libraries it uses

You need PowerShell 7.6 or later (it runs on .NET 10, which the engine needs) and, to collect, the Azure CLI signed in
with your own account (az login). There's no app registration. Examples:
  ./New-NetworkReport.ps1                                     every subscription the Azure CLI can see
  ./New-NetworkReport.ps1 -Subscription <subscription id>     one subscription; nothing else is listed
  ./New-NetworkReport.ps1 -Subscriptions <id>,<id>            these subscriptions
  ./New-NetworkReport.ps1 -EffectiveState -FollowReferences   also effective routes and referenced resources
  ./New-NetworkReport.ps1 -FromZip azscope-collection-....zip    report on a collection made earlier (no Azure access)
  ./New-NetworkReport.ps1 -Html network.html                  where to write the report

Collection runs only the read-only commands listed at the top of collect-network.ps1. Read it before you run it.
#>
param(
    # One subscription id. Nothing outside it is listed or read (except references, with -FollowReferences).
    [string]$Subscription = '',
    # Several subscription ids. With neither, every subscription the Azure CLI can see.
    [string[]]$Subscriptions = @(),
    # Effective routes and NSG rules, and BGP-learned routes. Needs the Network Effective State Reader role.
    [switch]$EffectiveState,
    # Read resources outside the scope that something in it points at, by id.
    [switch]$FollowReferences,
    # A collection zip made earlier by collect-network.ps1. Nothing is read from Azure.
    [string]$FromZip = '',
    # Where to write the report. Default: azscope-network-report-<time>.html in the current folder.
    [string]$Html = '',
    # Where to write the collection. A zip of the same name is made next to it. Ignored with -FromZip.
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (-not $Html) { $Html = Join-Path (Get-Location) "azscope-network-report-$stamp.html" }
$Html = [IO.Path]::GetFullPath($Html, (Get-Location).Path)
$render = Join-Path $PSScriptRoot 'Render-NetworkReport.ps1'
$collect = Join-Path $PSScriptRoot 'collect-network.ps1'

# The engine runs in a fresh PowerShell process, so libraries an Az module already loaded in this session can't
# clash with the ones in lib\.
# PowerShell installed as a .NET tool runs as dotnet pwsh.dll, so the host is started the same way.
$pwshExe = [Environment]::ProcessPath
$pwshPre = @()
if ([IO.Path]::GetFileNameWithoutExtension($pwshExe) -eq 'dotnet') { $pwshPre = @(Join-Path $PSHOME 'pwsh.dll') }
function Invoke-Render([string[]]$RenderArgs) {
    & $pwshExe @pwshPre -NoProfile -NonInteractive -File $render @RenderArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# Check the engine loads before anything is collected, so a long collection isn't wasted.
Invoke-Render @('-Check')

if ($FromZip) {
    if ($Subscription -or $Subscriptions.Count -gt 0 -or $EffectiveState -or $FollowReferences -or $OutDir) {
        throw '-FromZip reports on a collection made earlier, so the collection options (-Subscription, -Subscriptions, -EffectiveState, -FollowReferences, -OutDir) do not apply.'
    }
    $zip = [IO.Path]::GetFullPath($FromZip, (Get-Location).Path)
    if (-not (Test-Path -LiteralPath $zip -PathType Leaf)) { throw "The collection $zip was not found." }
}
else {
    if (-not (Test-Path -LiteralPath $collect -PathType Leaf)) { throw "collect-network.ps1 is missing from $PSScriptRoot." }
    if (-not $OutDir) { $OutDir = Join-Path (Get-Location) "azscope-collection-$stamp" }
    $OutDir = [IO.Path]::GetFullPath($OutDir, (Get-Location).Path)
    $collectArgs = @{ OutDir = $OutDir }
    if ($Subscription) { $collectArgs.Subscription = $Subscription }
    if ($Subscriptions.Count -gt 0) { $collectArgs.Subscriptions = $Subscriptions }
    if ($EffectiveState) { $collectArgs.EffectiveState = $true }
    if ($FollowReferences) { $collectArgs.FollowReferences = $true }
    Write-Host 'Collecting the network configuration (read-only)...'
    & $collect @collectArgs
    $zip = "$($OutDir.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)).zip"
    if (-not (Test-Path -LiteralPath $zip -PathType Leaf)) { throw "The collection didn't write $zip." }
}

Invoke-Render @('-Collection', $zip, '-Html', $Html)
