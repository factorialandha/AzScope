using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using Azure.Identity;

namespace AzScope.Core.Auth;

public enum AuthMode
{
    /// <summary>Reuse az login, then Azure PowerShell, then fall back to an interactive browser sign-in.</summary>
    Auto,
    AzureCli,
    AzurePowerShell,
    InteractiveBrowser,
    DeviceCode,
}

public sealed class AuthOptions
{
    /// <summary>The Azure CLI's first-party public client, so no tenant has to consent to an app of ours.</summary>
    public const string AzureCliClientId = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";

    public AuthMode Mode { get; set; } = AuthMode.Auto;
    public string? TenantId { get; set; }
    /// <summary>A public client id supplied by a tenant admin that blocks the CLI client. Never a secret.</summary>
    public string ClientId { get; set; } = AzureCliClientId;
    /// <summary>Device code prompt sink (CLI prints it; the app shows it in a dialog).</summary>
    public Func<DeviceCodeInfo, CancellationToken, Task>? DeviceCodeCallback { get; set; }
    /// <summary>Told once, just before a browser sign-in starts, so the CLI or status bar doesn't look stuck while it waits.</summary>
    public Action<string>? InteractivePrompt { get; set; }

    public const string BrowserPrompt = "Opening your browser to sign in… (waiting)";
}

/// <summary>
/// Builds the credential chain by hand so only the signed-in user's delegated credentials can be used.
/// No client secrets, certificates, managed identity, environment or workload identity: unlike
/// DefaultAzureCredential, nothing here can pick up a service principal by accident.
/// </summary>
public static class DelegatedCredential
{
    public const string ArmScope = "https://management.azure.com/.default";

    public static TokenCredential Create(AuthOptions o)
    {
        var cache = new TokenCachePersistenceOptions { Name = "AzScope" };   // OS credential store (DPAPI on Windows)

        TokenCredential Browser() => new AnnouncingCredential(new InteractiveBrowserCredential(new InteractiveBrowserCredentialOptions
        {
            ClientId = o.ClientId, TenantId = o.TenantId, TokenCachePersistenceOptions = cache,
            AdditionallyAllowedTenants = { "*" },
        }), o.InteractivePrompt);

        TokenCredential Cli() => new AzureCliCredential(new AzureCliCredentialOptions
        {
            TenantId = o.TenantId, AdditionallyAllowedTenants = { "*" }, ProcessTimeout = TimeSpan.FromSeconds(30),
        });

        TokenCredential Pwsh() => new AzurePowerShellCredential(new AzurePowerShellCredentialOptions
        {
            TenantId = o.TenantId, AdditionallyAllowedTenants = { "*" }, ProcessTimeout = TimeSpan.FromSeconds(30),
        });

        TokenCredential Device() => new DeviceCodeCredential(new DeviceCodeCredentialOptions
        {
            ClientId = o.ClientId, TenantId = o.TenantId, TokenCachePersistenceOptions = cache,
            AdditionallyAllowedTenants = { "*" },
            DeviceCodeCallback = o.DeviceCodeCallback ?? ((info, _) => { Console.Error.WriteLine(info.Message); return Task.CompletedTask; }),
        });

        return o.Mode switch
        {
            AuthMode.AzureCli => Cli(),
            AuthMode.AzurePowerShell => Pwsh(),
            AuthMode.InteractiveBrowser => Browser(),
            AuthMode.DeviceCode => Device(),
            _ => new FallthroughCredential([("Azure CLI", Cli()), ("Azure PowerShell", Pwsh())], ("browser sign-in", Browser())),
        };
    }

    private static readonly Regex Ansi = new(@"\x1B\[[0-9;?]*[A-Za-z]");
    private static readonly Regex ClixmlString = new(@"<S S=""Error"">(.*?)</S>", RegexOptions.Singleline);
    private static readonly Regex Aadsts = new(@"AADSTS\d+");
    // Azure.Identity wrappers and troubleshooting links that say nothing to the person reading the status line.
    private static readonly Regex Noise = new(@"The ChainedTokenCredential failed due to an unhandled exception:\s*|See the troubleshooting guide for more information\.?\s*(https://aka\.ms/\S+)?\s*");

    /// <summary>
    /// Turns a credential error into one readable line: strips ANSI colour codes and PowerShell CLIXML,
    /// keeps the first meaningful line, and appends the AADSTS code when there is one.
    /// </summary>
    public static string CleanMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message)) return "";
        var text = Ansi.Replace(message, "");
        if (text.Contains("CLIXML", StringComparison.Ordinal) || text.Contains("<Objs", StringComparison.Ordinal))
        {
            var parts = ClixmlString.Matches(text).Select(m => m.Groups[1].Value).ToList();
            var cut = text.IndexOf("#< CLIXML", StringComparison.Ordinal);
            if (cut < 0) cut = text.IndexOf("<Objs", StringComparison.Ordinal);
            var before = text[..Math.Max(0, cut)].TrimEnd();
            text = (before + " " + string.Concat(parts)).Trim();
            text = text.Replace("_x000D_", "").Replace("_x000A_", "\n");
            text = System.Net.WebUtility.HtmlDecode(text);
        }
        // PowerShell's CLIXML writes control characters as _xHHHH_, so its red error colour arrives as
        // "_x001B_[31;1m". Decode those, then strip the colour codes they spell out.
        if (text.Contains("_x", StringComparison.Ordinal)) text = Ansi.Replace(System.Xml.XmlConvert.DecodeName(text) ?? text, "");
        text = Noise.Replace(text, "");
        var line = text.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0) ?? "";
        line = Regex.Replace(line, @"\s+", " ");
        if (line.Length > 600) line = line[..597] + "...";
        var code = Aadsts.Match(text);
        return code.Success && !line.Contains(code.Value, StringComparison.Ordinal) ? $"{line} ({code.Value})" : line;
    }

    /// <summary>
    /// Sign-in options for Microsoft Graph Command Line Tools (Microsoft's own public client, the one Connect-MgGraph uses),
    /// for a read the Azure CLI's token can't make, such as PIM eligibility. A browser sign-in, or a device code when that
    /// is how the person signs in. Same tenant, same user, delegated only; nothing to register.
    /// </summary>
    public static AuthOptions GraphToolsOptions(AuthOptions o) => new()
    {
        Mode = o.Mode == AuthMode.DeviceCode ? AuthMode.DeviceCode : AuthMode.InteractiveBrowser,
        TenantId = o.TenantId,
        ClientId = AzScope.Core.Access.PimAccess.GraphToolsClientId,
        // A second sign-in window: say why, so it isn't mistaken for the first one failing.
        InteractivePrompt = o.InteractivePrompt is { } prompt ? m => prompt($"{m} Signing in to Microsoft Graph Command Line Tools to read PIM eligible roles, which the Azure CLI sign-in can't.") : null,
        DeviceCodeCallback = o.DeviceCodeCallback,
    };

    public static string Describe(AuthMode mode) => mode switch
    {
        AuthMode.AzureCli => "az login",
        AuthMode.AzurePowerShell => "Azure PowerShell",
        AuthMode.InteractiveBrowser => "interactive browser",
        AuthMode.DeviceCode => "device code",
        _ => "az login, else Azure PowerShell, else browser",
    };

    /// <summary>Reads the signed-in user's name from the token, for the audit trail. Does not validate it.</summary>
    public static string UserFromToken(string jwt)
    {
        try
        {
            var parts = jwt.Split('.');
            if (parts.Length < 2) return "";
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)));
            foreach (var claim in new[] { "upn", "unique_name", "preferred_username", "email", "oid" })
                if (doc.RootElement.TryGetProperty(claim, out var v) && v.ValueKind == JsonValueKind.String) return v.GetString() ?? "";
        }
        catch (FormatException) { }
        catch (JsonException) { }
        return "";
    }

    /// <summary>
    /// The token's tenant, and whether the user signed in as a guest there (B2B). A v1 ARM token for a guest
    /// carries an idp claim naming the user's home directory; a member's does not. Does not validate the token.
    /// </summary>
    public static (string? TenantId, bool Guest) TenantFromToken(string jwt)
    {
        try
        {
            var parts = jwt.Split('.');
            if (parts.Length < 2) return (null, false);
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)));
            var r = doc.RootElement;
            var tid = r.TryGetProperty("tid", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() : null;
            bool guest = r.TryGetProperty("idp", out var idp) && idp.ValueKind == JsonValueKind.String && idp.GetString() is { Length: > 0 } i
                         && (tid is null || !i.Contains(tid, StringComparison.OrdinalIgnoreCase));
            return (tid, guest);
        }
        catch (FormatException) { }
        catch (JsonException) { }
        return (null, false);
    }

    /// <summary>True when the token is an app-only token (service principal or managed identity).</summary>
    public static bool IsAppToken(string jwt)
    {
        try
        {
            var parts = jwt.Split('.');
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)));
            var r = doc.RootElement;
            if (r.TryGetProperty("idtyp", out var t) && t.GetString() == "app") return true;
            return !r.TryGetProperty("scp", out _) && r.TryGetProperty("roles", out _);
        }
        catch { return false; }
    }
}

/// <summary>
/// Tries cached developer sign-ins (Azure CLI, Azure PowerShell) in order and falls through to the final interactive
/// credential when they are unavailable or need the user again (MFA, expired session, WAM account mismatch).
/// Azure.Identity's ChainedTokenCredential stops at the first AuthenticationFailedException, so a PowerShell session
/// that needs MFA would otherwise abort the chain before the browser sign-in is tried.
/// </summary>
public sealed class FallthroughCredential(IReadOnlyList<(string Name, TokenCredential Credential)> cached, (string Name, TokenCredential Credential) final) : TokenCredential
{
    /// <summary>Why each cached sign-in was skipped on the last attempt, for the status line.</summary>
    public List<string> Skipped { get; } = [];

    /// <summary>The sign-in that produced the last token, for the snapshot's audit trail.</summary>
    public string? Used { get; private set; }

    /// <summary>Records which sign-in was used (and why earlier ones were skipped) on the snapshot.</summary>
    public static void Describe(TokenCredential credential, Model.Snapshot snap)
    {
        if (credential is not FallthroughCredential f || f.Used is null) return;
        snap.Meta.AuthMethod = f.Used;
        foreach (var s in f.Skipped) snap.Meta.Warnings.Add($"Sign-in skipped {s}");
    }

    public override AccessToken GetToken(TokenRequestContext context, CancellationToken ct) =>
        GetTokenAsync(context, ct).AsTask().GetAwaiter().GetResult();

    // Index of the sign-in that last worked (cached.Count means the final one). Later calls go straight to it, so
    // one browser sign-in serves the whole session and az/pwsh aren't started again for every token.
    private int _winner = -1;

    public override async ValueTask<AccessToken> GetTokenAsync(TokenRequestContext context, CancellationToken ct)
    {
        var winner = Volatile.Read(ref _winner);
        if (winner >= 0)
        {
            var (name, credential) = winner < cached.Count ? cached[winner] : final;
            try { return await credential.GetTokenAsync(context, ct).ConfigureAwait(false); }
            catch (Exception) when (!ct.IsCancellationRequested && winner < cached.Count)
            {
                // The az or PowerShell session that worked has gone (signed out, expired): try the whole chain again.
                Volatile.Write(ref _winner, -1);
            }
        }
        Skipped.Clear();
        for (var i = 0; i < cached.Count; i++)
        {
            var (name, credential) = cached[i];
            try
            {
                var token = await credential.GetTokenAsync(context, ct).ConfigureAwait(false);
                Used = name;
                Volatile.Write(ref _winner, i);
                return token;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is not OperationCanceledException)
            {
                // Any failure of a cached sign-in (MFA needed, an unknown PowerShell error, a missing or broken
                // az/pwsh, a timeout) means "not available here": move on, and never stop before the browser.
                Skipped.Add($"{name}: {DelegatedCredential.CleanMessage(ex.Message)}");
            }
        }
        try
        {
            var token = await final.Credential.GetTokenAsync(context, ct).ConfigureAwait(false);
            Used = final.Name;
            Volatile.Write(ref _winner, cached.Count);
            return token;
        }
        catch (Exception ex) when (ex is CredentialUnavailableException or AuthenticationFailedException)
        {
            var tried = string.Join("; ", Skipped.Append($"{final.Name}: {DelegatedCredential.CleanMessage(ex.Message)}"));
            throw new AuthenticationFailedException($"Could not sign in. {tried}", ex);
        }
    }
}

/// <summary>Says once that a browser sign-in is starting, then hands over to the browser credential.</summary>
public sealed class AnnouncingCredential(TokenCredential inner, Action<string>? announce) : TokenCredential
{
    private int _announced;
    // The credential chain asks for tokens on worker threads. The app's prompt sets a bound property, which WPF
    // only allows on the UI thread, so the prompt goes back to the context the credential was built on.
    private readonly SynchronizationContext? _context = SynchronizationContext.Current;

    private void Announce()
    {
        if (announce is null || Interlocked.Exchange(ref _announced, 1) != 0) return;
        if (_context is null || SynchronizationContext.Current == _context) announce(AuthOptions.BrowserPrompt);
        else _context.Post(static s => { var (a, m) = ((Action<string>, string))s!; a(m); }, (announce, AuthOptions.BrowserPrompt));
    }

    public override AccessToken GetToken(TokenRequestContext context, CancellationToken ct)
    {
        Announce();
        return inner.GetToken(context, ct);
    }

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext context, CancellationToken ct)
    {
        Announce();
        return inner.GetTokenAsync(context, ct);
    }
}

/// <summary>
/// One sign-in for the whole app session. Loading the subscription list, the scan and later refreshes ask for the
/// same credential, so a browser sign-in made for the list is reused (Azure.Identity keeps the account and refreshes
/// tokens silently, for other tenants too where their policies allow). A new credential is made only when the sign-in
/// method, tenant or client id changes. Delegated user sign-in only, as before.
/// </summary>
public sealed class CredentialSession
{
    private sealed class Entry
    {
        public required TokenCredential Credential;
        public Action<string>? Prompt;
        public Func<DeviceCodeInfo, CancellationToken, Task>? DeviceCode;
    }

    private readonly Dictionary<(AuthMode, string, string), Entry> _entries = [];
    private readonly object _lock = new();
    private readonly Func<AuthOptions, TokenCredential> _create;

    public CredentialSession() : this(DelegatedCredential.Create) { }

    /// <summary>For tests: builds the credential with <paramref name="create"/> instead of Azure.Identity.</summary>
    public CredentialSession(Func<AuthOptions, TokenCredential> create) => _create = create;

    /// <summary>The shared credential for these options. Their prompt and device-code callbacks replace the earlier ones.</summary>
    public TokenCredential Get(AuthOptions o)
    {
        var key = (o.Mode, (o.TenantId ?? "").Trim().ToLowerInvariant(), (o.ClientId ?? "").Trim().ToLowerInvariant());
        lock (_lock)
        {
            if (!_entries.TryGetValue(key, out var entry))
            {
                entry = new Entry { Credential = null! };
                var e = entry;
                // The credential calls these forwarders, so it always reaches the window that asked most recently.
                var shared = new AuthOptions
                {
                    Mode = o.Mode, TenantId = o.TenantId, ClientId = o.ClientId ?? AuthOptions.AzureCliClientId,
                    InteractivePrompt = m => e.Prompt?.Invoke(m),
                    DeviceCodeCallback = (info, ct) => e.DeviceCode is { } d ? d(info, ct) : DefaultDeviceCode(info),
                };
                entry.Credential = _create(shared);
                _entries[key] = entry;
            }
            entry.Prompt = o.InteractivePrompt;
            entry.DeviceCode = o.DeviceCodeCallback;
            return entry.Credential;
        }
    }

    /// <summary>Forgets every sign-in made this session (the next request signs in again).</summary>
    public void Clear() { lock (_lock) _entries.Clear(); }

    private static Task DefaultDeviceCode(DeviceCodeInfo info) { Console.Error.WriteLine(info.Message); return Task.CompletedTask; }
}
