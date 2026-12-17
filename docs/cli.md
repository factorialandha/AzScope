# Command line (`azs`)

`azs` runs the same engine headless. It was called `azan` when the project was AzureAnalyzer: installing AzScope over AzureAnalyzer removes `azan`, so update scripts and scheduled tasks to call `azs` with the same commands and exit codes.

```powershell
azs scan --out snapshot.json --html report.html --csv csv\           # every subscription you can see
azs scan --subscriptions <id>,<id> --effective --out snapshot.json   # chosen subscriptions, effective routes
azs export --in snapshot.json --vsdx network.vsdx --drawio network.drawio --svg network.svg
azs sample --out sample.json --vsdx sample.vsdx                      # built-in sample estate, no Azure needed
azs diff --old last-week.json --new today.json --csv changes.csv      # exit code 3 when a change needs review
azs refresh --in snapshot.json --subnet <subnet id> --out snapshot.json  # re-read one subnet's resources from ARM
azs reach --in snapshot.json --from vnet-app-prod/snet-api --to 10.20.1.10 --port 1433  # can it get there?
```

`azs exposure --in snapshot.json` lists every inbound path from the internet: VMs with their own public IP, public load balancer rules, Application Gateways, Azure Firewall DNAT rules, and PaaS resources whose own public endpoint is reachable (see below). For each it shows the ports, what is in front (nothing, a WAF or the firewall), the NSG rule that admits it and a risk. `--only-unfiltered` keeps the ones with no firewall or WAF in front. The same table is written as `internet-exposure.csv` with `--csv`.

For what Exposure covers (PaaS endpoints, web apps, Front Door, DDoS, Defender for Cloud, flow logs and more), see [features](features.md#exposure-in-detail).


`azs pack --in snapshot.json --out review.zip` builds a design-review pack: the interactive HTML, Visio, draw.io and SVG diagrams, every CSV and a `summary.md` of findings, guardrails, internet exposure, unused resources and overlaps, in one zip. The snapshot itself is not included. `--redact` first replaces subscription, tenant, resource group and resource names with stand-ins (vnet-01, nsg-03) and remaps IP addresses with a keyed, prefix-preserving scheme. Every path, finding and guardrail comes out the same, but the identifiers don't. Locations, SKUs, service tags, ports, reserved subnet names and privatelink zone names are kept, because the analysis needs them. Each pack uses a new key, so two redacted packs can't be lined up against each other.

`azs ip --in snapshot.json` is the IP address planner. It shows how full each subnet is (Azure keeps 5 addresses in each), the free ranges left in each VNet as the largest aligned blocks, and overlapping ranges between VNets, on-premises and peered VNets outside the scan. `--check 10.40.0.0/16` lists everything a proposed prefix would overlap (VNet spaces, peered ranges, on-premises, prefixes learned over BGP and Virtual WAN hubs), naming each one, and exits with 8 when it isn't free. Subnet use is written as `ip-usage.csv` with `--csv`.

`azs orphans --in snapshot.json` lists network resources nothing uses: unattached public IPs, NSGs and route tables, empty subnets, VPN and ExpressRoute gateways with no connections, and NAT gateways on no subnet. Each has a reason and an approximate monthly list price before discounts, so the costly ones come first. It only reports and never deletes anything. The same table is written as `orphans.csv` with `--csv`.

`azs guardrails --in snapshot.json` checks the snapshot against six landing-zone rules, per subscription: spokes egress through the firewall (`egress`), no RDP or SSH open to the internet (`mgmt`), every subnet has an NSG (`nsg`), on-premises traffic is inspected (`onprem`), public IPs only on infrastructure: firewall, gateways, NAT gateway, Application Gateway, Bastion and public load balancers (`pip`) and privatelink zones linked to the hub (`dns`). Each cell is pass, fail with the failing resources, or n/a with the reason. A spoke whose next hop is outside a single-subscription scan passes as inferred, and an estate with no hub firewall or gateway in scope is n/a for `egress` and `onprem`. `--off mgmt,dns` hides rules from the report and the CSV; it never changes anything in Azure. `--csv guardrails.csv` writes the table, and the exit code is 7 when any rule that is turned on fails.

Each guardrail cell also says which Azure Policy backs it in that subscription: enforced by a Deny policy, Deny but the assignment doesn't enforce it, audited only, applied by a deploy or modify policy, assigned with no compliance data yet (effect not known), or no recognised policy (observed here, not known to be enforced). Which policy backs a guardrail comes from the assignments that apply to the subscription (including those inherited from management groups, less those whose `notScopes` name the subscription or a management group above it, which the Resource Graph query reads from the subscription's `managementGroupAncestorsChain`) and, for initiatives, their member definitions; the latest compliance summary for network resources (`policyStates/latest/summarize`, a read) adds the effect and the non-compliant count, because a policy with nothing non-compliant can be missing from it. Built-in definitions are recognised by id and custom ones, such as Azure Landing Zones' `Deny-Subnet-Without-Nsg`, by name or initiative reference id.

`azs reach` checks one flow against a saved snapshot, hop by hop: source NSGs, routes, Azure Firewall rules, peerings and the destination NSGs. Each hop is marked **confirmed** when it comes from Azure's effective routes or effective security rules, or **inferred** when it is worked out from configuration. It exits with 0 when the flow is allowed, 5 when it is blocked and 6 when the snapshot can't tell, for example when only an FQDN application rule could allow it. It never calls Azure.

`--auth auto|cli|powershell|browser|devicecode` and `--tenant <id>` choose how to sign in.

A long scan can outlive its sign-in. When that happens, the app keeps what it has read and carries on from there when you sign in and start the same scan again. `azs` saves a `.checkpoint.json` next to `--out`, exits with code 4, and carries on with `--resume <file>`. The checkpoint holds the same data as a snapshot, so keep it where you keep snapshots; it is deleted once the resumed scan finishes.

Snapshots hold IP addresses and rule sets. Add `--encrypt` to save the snapshot and any checkpoint encrypted with Windows DPAPI for your account, so only you on this machine can open them. Encrypted snapshots open in the app and in `azs` like plain ones.

---

[Back to the README](../README.md)
