# Contributing

Thanks for your interest. Issues and pull requests are welcome.

## Ground rules

- **Read-only.** Nothing may change an Azure or Entra environment: no PUT, PATCH, DELETE or action calls other than
  documented read-only list actions, no remediation buttons, no deploys. Pull requests that add a write path are
  declined.
- **Delegated sign-in only.** The app runs as the signed-in user with the Azure CLI's or Graph Command Line Tools'
  public client. No app registrations, client secrets or service principals.
- **Offline parity.** A new collector should also work from the standalone offline scripts
  (`collect-network.ps1`, `collect-access.ps1`), so people can collect by hand and import.
- **Don't block the UI thread.** Do work asynchronously and marshal only results back.
- **No real tenant data.** Tests use the synthetic estates under `tests/` and `src/AzScope.Core/Sample`, with
  example domains (`contoso.example`), documentation IP ranges and placeholder GUIDs. Never commit a snapshot,
  offline zip, identity file, export or screenshot from a real tenant.

## Building and testing

Requires the .NET 10 SDK. The app is Windows-only (WPF); the core library and tests also run on Linux and macOS.

```powershell
dotnet test
dotnet run --project src/AzScope.App
```

Some offline-collection tests need PowerShell 7.6.

## Pull requests

- Target the `preview` branch. Changes are promoted from `preview` to `beta` to `main`; `main` holds released code.
- Keep each pull request to one change, with tests.
- Describe what changed and which Azure or Graph read calls it adds, if any.
