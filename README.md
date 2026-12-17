<p align="center"><img src="assets/logo/png/azscope-128.png" width="96" height="96" alt="AzScope logo"></p>

<h1 align="center">AzScope</h1>

<p align="center"><b>See how your Azure network really flows, and what the internet can reach.</b><br>
A read-only Windows desktop app that scans Azure as you, draws every path to the internet and on-premises, and flags what is exposed.</p>

<p align="center">
  <a href="https://github.com/factorialandha/AzScope/releases">Download</a> ·
  <a href="docs/features.md">Features</a> ·
  <a href="docs/offline.md">Offline mode</a> ·
  <a href="docs/cli.md">CLI</a> ·
  <a href="docs/sign-in-and-permissions.md">Permissions</a>
</p>

<p align="center"><img src="docs/images/exposure.png" width="900" alt="AzScope Exposure view: every way in from the internet, riskiest first, with the path to the VM in the details panel"></p>

## Features

<table>
<tr>
<td width="50%" valign="top">
<img src="docs/images/topology-dark.png" alt="Topology view in the dark theme: hub and spoke diagram with a subnet selected and its paths in the inspector"><br>
<b>Topology.</b> Subscriptions, VNets and subnets in a hub-and-spoke diagram, with layers for internet, on-premises, east-west and peering. Click a subnet to trace its paths hop by hop.
</td>
<td width="50%" valign="top">
<img src="docs/images/findings.png" alt="Findings view: findings by severity, internet-reachable ones first, with evidence in the details panel"><br>
<b>Findings.</b> Firewall bypass, open management ports, default outbound access, asymmetric routing, shadowed NSG rules and more, with internet-reachable ones first.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/images/entra-users-dark.png" alt="Entra Users view in the dark theme: privileged role holders and, for one person, the changes they made and the smaller roles that would cover them"><br>
<b>Identity and least privilege.</b> Azure RBAC, Entra roles, PIM and Conditional Access. For each admin, the changes they actually made and the smallest roles that cover them.
</td>
<td width="50%" valign="top">
<img src="docs/images/scan-dialog.png" alt="New scan dialog: choose network, resource access and Entra, how to sign in and which subscriptions"><br>
<b>Scan your way.</b> One subscription, a few or all of them, with your own sign-in. Or collect offline with a standalone script and import the zip.
</td>
</tr>
</table>

Also: **Egress** per subnet (NAT gateway, firewall, NVA, forced tunnel, default outbound), computed and effective **routes**, flattened **Azure Firewall** and **NSG** rules, **hybrid** gateways and BGP, **DNS** and Private Resolver, **Changes** between snapshots, **Reachability** checks, landing-zone **guardrails**, an **IP planner** and **orphaned** resources. Light and dark themes follow Windows. See [all features](docs/features.md).

### Exports

- **Visio (.vsdx)** and **draw.io**, a page per subscription with Azure icons
- **Interactive HTML**: one offline file with the diagram, egress, findings and firewall rules (below, a real export of the sample estate)
- **PNG / SVG**, **JSON** snapshots and **CSV** per table
- **Identity report** (HTML) and a redacted **review pack**

<p align="center"><img src="docs/images/html-report.png" width="820" alt="The interactive HTML report exported from the sample estate, tracing one subnet's internet and on-premises paths"></p>

## Read-only and private by design

- **Never changes Azure.** Every request passes an allow-list: GET, plus a few read-only POSTs (Resource Graph, effective routes and NSGs). Anything else is refused before it leaves your machine. Secrets such as VPN shared keys, connection strings and app credentials are never read.
- **Your own sign-in only.** Azure CLI, Azure PowerShell or a browser sign-in. No app registration, service principal or client secret. **Reader** is enough; one optional custom role adds effective routes. [Details](docs/sign-in-and-permissions.md)
- **Offline if you prefer.** Standalone, signed PowerShell scripts collect with `az` and AzScope imports the zip, so the app never talks to your tenant. [Offline mode](docs/offline.md)
- **Data stays local.** Snapshots can be encrypted with Windows DPAPI, and review packs can redact IP addresses.

## Install

Download the latest release from [GitHub Releases](https://github.com/factorialandha/AzScope/releases):

- `AzScope-<version>-x64.msi`: installer, adds `azscope` to PATH and checks for updates
- `AzScope-<version>-x64-portable.zip`: two signed executables, no install

Requires Windows 10 or 11 (x64). Pre-releases of `preview` and `beta` are published there too, never marked as latest. [More on installing and building](docs/building.md)

## Quick start

1. Sign in with `az login` (or let AzScope open a browser sign-in).
2. Open AzScope, choose **Scan**, pick your subscriptions and **Review scope**.
3. Start on **Exposure**, then explore **Topology** and **Findings**. Export from the **Export** menu.

No Azure handy? Choose **Open > Sample estate** to explore a fictional estate, no sign-in needed.

```powershell
azscope scan --subscription <id> --out snapshot.json --html report.html   # headless scan
azscope exposure --in snapshot.json --only-unfiltered                      # nothing in front
```

More in the [CLI reference](docs/cli.md).

## Documentation

| Guide | What's in it |
| --- | --- |
| [Features](docs/features.md) | Every view and export, and what Exposure covers |
| [Sign-in and permissions](docs/sign-in-and-permissions.md) | Sign-in methods, roles, the read-only guarantee, single-subscription mode |
| [Offline mode](docs/offline.md) | Collection scripts, import, and the PowerShell-only network report |
| [Identity](docs/identity.md) | Azure RBAC, Entra roles, PIM, Conditional Access, least privilege, finding codes |
| [CLI](docs/cli.md) | `azscope` commands and exit codes |
| [Install, build and releases](docs/building.md) | MSI and portable zip, release channels, building from source, project layout |

<sub>Screenshots use fictional sample data. The app screens are rendered from AzScope's UI design with that data; the HTML report is a real export of the built-in sample estate.</sub>

## Contributing, security and license

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in a public issue.

[MIT](LICENSE). Third-party material (the Enterprise Access Model classification and the Entra audit activity list) keeps its own terms: see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

AzScope is an independent open source project. It is not affiliated with, endorsed by or supported by Microsoft. Microsoft, Azure and Microsoft Entra are trademarks of the Microsoft group of companies.
