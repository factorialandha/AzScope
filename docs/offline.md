# Offline mode

Use AzScope without it ever connecting to your tenant, or build the network report with PowerShell alone.

## Collect with the Azure CLI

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

---

[Back to the README](../README.md)
