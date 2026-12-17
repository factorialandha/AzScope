# AzScope 0.2.0

First release under the AzScope name. AzScope was previously called AzureAnalyzer.

## Changes since AzureAnalyzer 0.1.x

- **The command line tool is now `azs`** (it was `azan`). Update scripts that call `azan`; the commands and options are unchanged. See [docs/cli.md](https://github.com/factorialandha/AzScope/blob/preview/docs/cli.md).
- The app is now `AzScope.exe`, with a new logo. Installing the MSI replaces an existing AzureAnalyzer install.
- Settings are copied once from `%LocalAppData%\AzureAnalyzer`. Saved snapshots and offline collection zips from AzureAnalyzer still open.
- You will be asked to sign in once more, because the sign-in cache was renamed.
- Diagram icons are new, original artwork (MIT licensed).
