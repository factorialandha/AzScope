# Install, build and releases

## Install

Each release on [GitHub Releases](https://github.com/factorialandha/AzScope/releases) has:

- `AzScope-<version>-x64.msi`: per-machine installer with a Start menu shortcut, and `azs` added to PATH. Upgrades in place; silent install with `msiexec /i AzScope-<version>-x64.msi /qn`.
- `AzScope-<version>-x64-portable.zip`: two signed executables, no install needed. The portable `AzScope.exe` carries WPF's native DLLs inside it. On its first start it unpacks them (about 8 MB) to `%TEMP%\.net\AzScope\<hash>\`, a new folder for each build, and .NET never removes them. Delete old folders there when you like. The installed app keeps those DLLs next to the exe and unpacks nothing.

Releases are built, signed and published by Outpost (`ci/pipeline.yml`) on every push to `main`, tagged `v<Version>` from `Directory.Build.props`. Bump the version there before promoting beta to main, or the release step finds the tag already exists.

## Releases

Changes flow `preview` to `beta` to `main`. Pushes to `preview` only run the tests and build. Every push to `beta` publishes a signed GitHub pre-release of the next version, `v<version>-beta.<run>` (`<run>` is the Outpost run id), with the same signed MSI, portable zip and collection scripts as a release. Every push to `main` publishes a GitHub Release, `v<version>`, which is the latest stable release. Pre-releases are never marked as latest, and only the 5 newest are kept. Pull requests, including those from forks, are never built, signed or published.

## Build

```powershell
dotnet test
dotnet run --project src/AzScope.App
dotnet publish src/AzScope.App -c Release -r win-x64 --self-contained -p:PublishSingleFile=true
```

Requires the .NET 10 SDK.

To build the MSI locally: `dotnet publish` the app and CLI into `dist/payload` as `ci/pipeline.yml` does, then run `dotnet build installer -c Release`. When you rebuild it with a different `-p:Version`, add `--no-incremental`. Without it the incremental build looks for the old version's output and fails with MSB3030.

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
src/AzScope.Cli    headless CLI (azs.exe)
tests/                   xunit tests for Core
installer/               WiX MSI (built on Windows only)
ci/pipeline.yml          Outpost CI: tests on Linux, Windows build and MSI, signing and releases on beta and main
```

## Icons

The diagram icons are AzScope's own, drawn for this project and covered by its MIT license. Their SVG sources and the script that draws them are in `assets/diagram-icons/`. The draw.io export names shapes from draw.io's own built-in Azure library, which draw.io supplies; AzScope ships none of Microsoft's icons.

---

[Back to the README](../README.md)
