# Security policy

AzScope reads Azure and Microsoft Entra configuration as the signed-in user. It never writes to Azure, never
reads secrets such as VPN shared keys or app credentials, and uses no app registration of its own.

## Reporting a vulnerability

Please report security issues privately through GitHub:
**Security > Report a vulnerability** on this repository (a private security advisory).
Don't open a public issue or pull request for a vulnerability.

Include what you found, the version (from the release or installer name), and steps to reproduce. Never include
snapshots, offline collection zips, identity files or screenshots from a real tenant: they describe that tenant's
network and access. Use the sample estate (`azscope sample`) or a redacted review pack (`azscope pack --redact`).

## Supported versions

Only the latest release on [GitHub Releases](../../releases) gets security fixes. Preview pre-releases are for
testing.

## What counts

In scope, for example:

- any code path that writes to Azure or Entra, or calls a non-read API;
- reading or storing secrets, tokens or keys;
- tenant data leaking out of a snapshot, export or redacted review pack;
- the offline collection scripts doing anything beyond the read-only calls the README lists.

Findings the app reports about *your* Azure estate are not vulnerabilities in AzScope.
