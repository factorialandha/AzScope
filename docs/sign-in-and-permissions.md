# Sign-in and permissions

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

## Read-only guarantee

Every HTTP request goes through an allow-list. GET is allowed, and POST only to Resource Graph queries and the read-only effective route, effective NSG, learned route and BGP status operations. Anything else, and any path containing `sharedKey` or `listKeys`, is refused before it leaves the machine.

## Single-subscription mode

Scan exactly one subscription without listing tenants or other subscriptions. Pick **One subscription** in the scan dialog, or:

```powershell
azscope scan --subscription 00000000-0000-0000-0000-000000000000 --out snapshot.json --vsdx network.vsdx
```

Use the subscription id (a GUID); `az account show --query id -o tsv` prints it. Peerings, hub firewalls and gateways in other subscriptions appear as dashed **Outside scope** placeholders. `--follow-references` reads those referenced resources by id (when you have access) without enumerating their subscriptions.

---

[Back to the README](../README.md)
