#Requires -Version 7.2
<#
Read-only. Never connects to Azure.

Turns a network collection zip (from collect-network.ps1) into AzScope's single-page interactive HTML report,
using AzScope's own analysis engine from the lib\ folder next to this script. New-NetworkReport.ps1 runs it for
you; run it on its own to report on a collection made earlier, even on a machine with no Azure access:
  ./Render-NetworkReport.ps1 -Collection azscope-collection-20261130-0930.zip -Html network.html

It needs PowerShell 7.6 or later, which runs on .NET 10.
#>
[CmdletBinding(DefaultParameterSetName = 'Render')]
param(
    # The collection zip (or its unzipped folder) that collect-network.ps1 wrote.
    [Parameter(Mandatory, ParameterSetName = 'Render')][string]$Collection,
    # Where to write the report.
    [Parameter(Mandatory, ParameterSetName = 'Render')][string]$Html,
    # Only check that the engine loads, and exit.
    [Parameter(Mandatory, ParameterSetName = 'Check')][switch]$Check,
    # The folder holding AzScope.Core.dll and the libraries it uses.
    [string]$LibDir = (Join-Path $PSScriptRoot 'lib')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

function Stop-WithMessage([string]$Message, [int]$Code) {
    [Console]::Error.WriteLine($Message)
    exit $Code
}

# AzScope.Core is built for .NET 10. PowerShell 7.6 runs on it; 7.5 and earlier (and Windows PowerShell 5.1)
# run on older runtimes and can't load it.
if ([Environment]::Version.Major -lt 10) {
    Stop-WithMessage "The report needs PowerShell 7.6 or later (it runs on .NET 10). This is PowerShell $($PSVersionTable.PSVersion) on .NET $([Environment]::Version). Install it from https://aka.ms/powershell, then run pwsh again." 2
}
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Stop-WithMessage "PowerShell is in $($ExecutionContext.SessionState.LanguageMode) mode here (an AppLocker or WDAC policy), which doesn't allow loading the report engine. Run this where the policy allows signed scripts, or render the collection elsewhere with -Collection." 3
}

$LibDir = [IO.Path]::GetFullPath($LibDir, (Get-Location).Path)
$core = Join-Path $LibDir 'AzScope.Core.dll'
if (-not (Test-Path -LiteralPath $core -PathType Leaf)) { Stop-WithMessage "AzScope.Core.dll was not found in $LibDir. Keep the lib folder next to this script." 4 }

# Load every library in lib\ that PowerShell hasn't loaded already (it ships some, such as System.* packages).
$loaded = @{}
foreach ($a in [AppDomain]::CurrentDomain.GetAssemblies()) { $loaded[$a.GetName().Name] = $true }
foreach ($dll in Get-ChildItem -LiteralPath $LibDir -Filter *.dll -File) {
    $name = [IO.Path]::GetFileNameWithoutExtension($dll.Name)
    if ($loaded.ContainsKey($name)) { continue }
    try { Add-Type -LiteralPath $dll.FullName }
    catch {
        # An older PowerShell ships an older copy of the same library, which then can't be replaced.
        if ($_.Exception.ToString() -match 'manifest definition does not match|FileLoadException') {
            Stop-WithMessage "Couldn't load $($dll.Name) because this PowerShell ($($PSVersionTable.PSVersion)) ships an older version of it. The report needs PowerShell 7.6 or later: https://aka.ms/powershell" 2
        }
        Stop-WithMessage "Couldn't load $($dll.Name): $($_.Exception.Message)" 5
    }
}
$version = [Reflection.AssemblyName]::GetAssemblyName($core).Version
if ($Check) { Write-Host "Report engine ready: AzScope.Core $version on .NET $([Environment]::Version)."; exit 0 }

$Collection = [IO.Path]::GetFullPath($Collection, (Get-Location).Path)
$Html = [IO.Path]::GetFullPath($Html, (Get-Location).Path)
if (-not (Test-Path -LiteralPath $Collection)) { Stop-WithMessage "The collection $Collection was not found." 6 }

Write-Host "Analysing $Collection..."
try {
    $snapshot = [AzScope.Core.Offline.OfflineImport]::ImportAsync($Collection, $null, [Threading.CancellationToken]::None, $null).GetAwaiter().GetResult()
}
catch {
    $e = $_.Exception; while ($e.InnerException -and $e -is [Management.Automation.MethodInvocationException]) { $e = $e.InnerException }
    Stop-WithMessage "The collection couldn't be read: $($e.Message)" 7
}
foreach ($w in $snapshot.Meta.Warnings) { Write-Warning $w }

$page = [AzScope.Core.Export.HtmlReport]::Render($snapshot)
$dir = Split-Path -Parent $Html
if ($dir) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
[IO.File]::WriteAllText($Html, $page, [Text.UTF8Encoding]::new($false))

$inv = $snapshot.Inventory
$subnets = 0; foreach ($v in $inv.VirtualNetworks) { $subnets += $v.Subnets.Count }
Write-Host "Report: $Html"
Write-Host "  $($inv.Subscriptions.Count) subscription(s), $($inv.VirtualNetworks.Count) VNet(s), $subnets subnet(s), $($snapshot.Findings.Count) finding(s). AzScope.Core $version."
exit 0
