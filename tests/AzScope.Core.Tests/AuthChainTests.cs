using Azure.Core;
using Azure.Identity;
using AzScope.Core.Auth;

namespace AzScope.Core.Tests;

public class AuthChainTests
{
    private sealed class Fake(Func<Exception?> fail, List<string> calls, string name) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext c, CancellationToken ct) => GetTokenAsync(c, ct).AsTask().Result;
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext c, CancellationToken ct)
        {
            calls.Add(name);
            if (fail() is { } ex) throw ex;
            return ValueTask.FromResult(new AccessToken(name, DateTimeOffset.UtcNow.AddHours(1)));
        }
    }

    private static readonly TokenRequestContext Ctx = new([DelegatedCredential.ArmScope]);

    // What Azure PowerShell returns when the cached session needs MFA again: CLIXML with ANSI colours.
    private const string PwshMfa = "Azure PowerShell authentication failed due to an unknown error. \u001b[31;1m#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><S S=\"Error\">Get-AzAccessToken: User interaction is required (MFA). AADSTS50076: Due to a configuration change_x000D__x000A_</S><S S=\"Error\">Trace ID: 1234_x000D__x000A_</S></Objs>\u001b[0m";

    [Fact]
    public async Task Interaction_required_from_cli_and_powershell_falls_through_to_browser()
    {
        var calls = new List<string>();
        var chain = new FallthroughCredential(
            [("Azure CLI", new Fake(() => new AuthenticationFailedException("InteractionRequired: login hint doesn't match any WebAccount"), calls, "cli")),
             ("Azure PowerShell", new Fake(() => new AuthenticationFailedException(PwshMfa), calls, "pwsh"))],
            ("browser sign-in", new Fake(() => null, calls, "browser")));

        var token = await chain.GetTokenAsync(Ctx, default);

        Assert.Equal("browser", token.Token);
        Assert.Equal(["cli", "pwsh", "browser"], calls);
        Assert.Equal(2, chain.Skipped.Count);
        Assert.Equal("browser sign-in", chain.Used);
        var snap = new AzScope.Core.Model.Snapshot();
        FallthroughCredential.Describe(chain, snap);
        Assert.Equal("browser sign-in", snap.Meta.AuthMethod);
        Assert.Equal(2, snap.Meta.Warnings.Count(w => w.StartsWith("Sign-in skipped")));
        Assert.DoesNotContain("CLIXML", chain.Skipped[1]);
        Assert.False(chain.Skipped[1].Contains((char)27));
    }

    [Fact]
    public async Task First_working_cached_sign_in_wins_without_prompting()
    {
        var calls = new List<string>();
        var chain = new FallthroughCredential(
            [("Azure CLI", new Fake(() => new CredentialUnavailableException("az not installed"), calls, "cli")),
             ("Azure PowerShell", new Fake(() => null, calls, "pwsh"))],
            ("browser sign-in", new Fake(() => null, calls, "browser")));

        Assert.Equal("pwsh", (await chain.GetTokenAsync(Ctx, default)).Token);
        Assert.Equal(["cli", "pwsh"], calls);
    }

    [Fact]
    public async Task When_everything_fails_the_error_lists_each_method_in_one_line()
    {
        var calls = new List<string>();
        var chain = new FallthroughCredential(
            [("Azure CLI", new Fake(() => new CredentialUnavailableException("az not installed"), calls, "cli"))],
            ("browser sign-in", new Fake(() => new AuthenticationFailedException("AADSTS53003: Access has been blocked by Conditional Access policies."), calls, "browser")));

        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => chain.GetTokenAsync(Ctx, default).AsTask());
        var line = DelegatedCredential.CleanMessage(ex.Message);
        Assert.Contains("Azure CLI: az not installed", line);
        Assert.Contains("AADSTS53003", line);
        Assert.DoesNotContain("\n", line);
    }

    [Fact]
    public void Clean_message_strips_clixml_and_ansi_and_keeps_the_aadsts_code()
    {
        var line = DelegatedCredential.CleanMessage(PwshMfa);
        Assert.Equal("Azure PowerShell authentication failed due to an unknown error. Get-AzAccessToken: User interaction is required (MFA). AADSTS50076: Due to a configuration change", line);
        Assert.Equal("Something broke (AADSTS700016)", DelegatedCredential.CleanMessage("Something broke\nAADSTS700016: app not found"));
    }

    // The error from the Scan dialog's "Load list" on a build before the fall-through, as Azure.Identity words it.
    private const string ScanDialog = "The ChainedTokenCredential failed due to an unhandled exception: Azure PowerShell authentication failed due to an unknown error. See the troubleshooting guide for more information. https://aka.ms/azsdk/net/identity/powershellcredential/troubleshoot #< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj S=\"progress\" RefId=\"0\"><TN RefId=\"0\"><T>System.Management.Automation.PSCustomObject</T></TN></Obj></Objs>";

    [Fact]
    public void Clean_message_hides_the_chain_wrapper_the_troubleshooting_link_and_bare_clixml()
    {
        var line = DelegatedCredential.CleanMessage(ScanDialog);
        Assert.Equal("Azure PowerShell authentication failed due to an unknown error.", line);
    }

    [Fact]
    public async Task Any_cached_sign_in_failure_falls_through_to_the_browser()
    {
        var calls = new List<string>();
        var chain = new FallthroughCredential(
            [("Azure CLI", new Fake(() => new System.ComponentModel.Win32Exception("The system cannot find the file specified"), calls, "cli")),
             ("Azure PowerShell", new Fake(() => new InvalidOperationException(ScanDialog), calls, "pwsh"))],
            ("browser sign-in", new Fake(() => null, calls, "browser")));

        Assert.Equal("browser", (await chain.GetTokenAsync(Ctx, default)).Token);
        Assert.Equal(["cli", "pwsh", "browser"], calls);
        Assert.DoesNotContain(chain.Skipped, s => s.Contains("CLIXML") || s.Contains("ChainedTokenCredential"));
    }

    [Fact]
    public async Task Cancelling_stops_the_chain_instead_of_opening_a_browser()
    {
        var calls = new List<string>();
        using var cts = new CancellationTokenSource();
        var chain = new FallthroughCredential(
            [("Azure CLI", new Fake(() => { cts.Cancel(); return new OperationCanceledException(); }, calls, "cli"))],
            ("browser sign-in", new Fake(() => null, calls, "browser")));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => chain.GetTokenAsync(Ctx, cts.Token).AsTask());
        Assert.Equal(["cli"], calls);
    }

    [Fact]
    public async Task The_browser_sign_in_is_announced_once_and_only_when_it_is_reached()
    {
        var said = new List<string>();
        var calls = new List<string>();
        var chain = new FallthroughCredential(
            [("Azure CLI", new Fake(() => new CredentialUnavailableException("az not installed"), calls, "cli"))],
            ("browser sign-in", new AnnouncingCredential(new Fake(() => null, calls, "browser"), said.Add)));
        await chain.GetTokenAsync(Ctx, default);
        await chain.GetTokenAsync(Ctx, default);
        Assert.Equal([AuthOptions.BrowserPrompt], said);

        said.Clear();
        var cached = new FallthroughCredential(
            [("Azure CLI", new Fake(() => null, calls, "cli"))],
            ("browser sign-in", new AnnouncingCredential(new Fake(() => null, calls, "browser"), said.Add)));
        await cached.GetTokenAsync(Ctx, default);
        Assert.Empty(said);   // az worked, so no browser and nothing said
    }

    /// <summary>A one-thread context standing in for the WPF dispatcher.</summary>
    private sealed class UiThread : SynchronizationContext, IDisposable
    {
        private readonly System.Collections.Concurrent.BlockingCollection<(SendOrPostCallback, object?)> _queue = new();
        public readonly Thread Thread;
        public UiThread()
        {
            Thread = new Thread(() =>
            {
                SetSynchronizationContext(this);
                foreach (var (d, s) in _queue.GetConsumingEnumerable()) d(s);
            }) { IsBackground = true };
            Thread.Start();
        }
        public override void Post(SendOrPostCallback d, object? state) => _queue.Add((d, state));
        public Task<T> Run<T>(Func<T> f)
        {
            var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
            Post(_ => { try { tcs.SetResult(f()); } catch (Exception e) { tcs.SetException(e); } }, null);
            return tcs.Task;
        }
        public void Dispose() => _queue.CompleteAdding();
    }

    [Fact]
    public async Task Browser_prompt_from_a_worker_thread_runs_on_the_thread_that_built_the_credential()
    {
        // Regression: the app's prompt sets a WPF-bound property; called on the token worker thread it threw
        // "The calling thread cannot access this object because a different thread owns it."
        using var ui = new UiThread();
        var ran = new TaskCompletionSource<Thread>(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = new List<string>();
        var credential = await ui.Run(() => new AnnouncingCredential(new Fake(() => null, calls, "browser"), _ => ran.TrySetResult(Thread.CurrentThread)));

        await Task.Run(async () => await credential.GetTokenAsync(Ctx, default));

        var on = await ran.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Same(ui.Thread, on);
    }

    [Fact]
    public async Task Browser_prompt_without_a_context_runs_inline()
    {
        string? said = null;
        var calls = new List<string>();
        var credential = await Task.Run(() => new AnnouncingCredential(new Fake(() => null, calls, "browser"), m => said = m));
        await credential.GetTokenAsync(Ctx, default);
        Assert.Equal(AuthOptions.BrowserPrompt, said);   // the CLI has no context, so it prints straight away
    }

    [Theory]
    [InlineData("_x001B_[31;1mGet-AzAccessToken: _x001B_[0m_x001B_[31;1mRun Connect-AzAccount to login._x001B_[0m")]
    [InlineData("#< CLIXML <Objs Version=\"1.1.0.1\"><S S=\"Error\">_x001B_[31;1mGet-AzAccessToken: _x001B_[0m_x001B_[31;1mRun Connect-AzAccount to login._x001B_[0m_x000D__x000A_</S></Objs>")]
    public void Clean_message_strips_encoded_colour_codes(string raw)
    {
        var clean = DelegatedCredential.CleanMessage(raw);
        Assert.Equal("Get-AzAccessToken: Run Connect-AzAccount to login.", clean);
    }

    [Fact]
    public async Task After_the_browser_sign_in_later_tokens_go_straight_to_it()
    {
        // Seen in use: loading the list signed the user in, then the scan asked again. The chain now remembers what worked.
        var calls = new List<string>();
        var chain = new FallthroughCredential(
            [("Azure CLI", new Fake(() => new CredentialUnavailableException("az not installed"), calls, "cli"))],
            ("browser sign-in", new Fake(() => null, calls, "browser")));
        await chain.GetTokenAsync(Ctx, default);
        await chain.GetTokenAsync(new TokenRequestContext([DelegatedCredential.ArmScope], tenantId: "other-tenant"), default);
        await chain.GetTokenAsync(Ctx, default);
        Assert.Equal(["cli", "browser", "browser", "browser"], calls);
        Assert.Equal("browser sign-in", chain.Used);
        Assert.Single(chain.Skipped);   // kept from the attempt that chose the browser, for the snapshot
    }

    [Fact]
    public async Task A_cached_sign_in_that_stops_working_sends_the_chain_round_again()
    {
        var calls = new List<string>();
        var cliWorks = true;
        var chain = new FallthroughCredential(
            [("Azure CLI", new Fake(() => cliWorks ? null : new CredentialUnavailableException("az logged out"), calls, "cli"))],
            ("browser sign-in", new Fake(() => null, calls, "browser")));
        await chain.GetTokenAsync(Ctx, default);
        cliWorks = false;
        var token = await chain.GetTokenAsync(Ctx, default);
        Assert.Equal("browser", token.Token);
        Assert.Equal(["cli", "cli", "cli", "browser"], calls);
    }

    [Fact]
    public void A_session_reuses_one_credential_for_the_same_sign_in()
    {
        var session = new CredentialSession();
        var said = new List<string>();
        var first = session.Get(new AuthOptions { Mode = AuthMode.InteractiveBrowser, InteractivePrompt = m => said.Add("list " + m) });
        var again = session.Get(new AuthOptions { Mode = AuthMode.InteractiveBrowser, InteractivePrompt = m => said.Add("scan " + m) });
        Assert.Same(first, again);
        Assert.Same(first, session.Get(new AuthOptions { Mode = AuthMode.InteractiveBrowser, TenantId = null }));
        Assert.NotSame(first, session.Get(new AuthOptions { Mode = AuthMode.InteractiveBrowser, TenantId = "contoso.example" }));
        Assert.NotSame(first, session.Get(new AuthOptions { Mode = AuthMode.DeviceCode }));
        session.Clear();
        Assert.NotSame(first, session.Get(new AuthOptions { Mode = AuthMode.InteractiveBrowser }));
    }

    [Fact]
    public async Task A_shared_credential_prompts_through_the_latest_caller()
    {
        // The credential is reused, so its "opening your browser" message and device code must reach whoever asks now.
        AuthOptions? built = null;
        var session = new CredentialSession(o => { built = o; return new Fake(() => null, [], "x"); });
        var said = new List<string>();
        session.Get(new AuthOptions { InteractivePrompt = m => said.Add("list"), DeviceCodeCallback = (_, _) => { said.Add("list code"); return Task.CompletedTask; } });
        session.Get(new AuthOptions { InteractivePrompt = m => said.Add("scan"), DeviceCodeCallback = (_, _) => { said.Add("scan code"); return Task.CompletedTask; } });
        built!.InteractivePrompt!(AuthOptions.BrowserPrompt);
        await built.DeviceCodeCallback!(default!, default);
        Assert.Equal(["scan", "scan code"], said);
    }
}
