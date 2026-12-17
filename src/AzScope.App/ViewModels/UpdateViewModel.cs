using System.Diagnostics;
using System.IO;
using System.Net.Http;
using AzScope.Core.Updates;
using CommunityToolkit.Mvvm.ComponentModel;
using AppSettings = AzScope.App.Services.Settings;

namespace AzScope.App.ViewModels;

/// <summary>
/// Looks for a newer AzScope on GitHub Releases and offers it in a banner. Checking reads one public GitHub page
/// anonymously; nothing is downloaded or installed until the user asks, and an install always shows Windows'
/// own installer. Every network call runs off the UI thread, and a start-up check fails silently when offline.
/// </summary>
public sealed partial class UpdateViewModel : ObservableObject
{
    /// <summary>Start-up checks run at most this often; "Check for updates now" always checks.</summary>
    private static readonly TimeSpan StartupInterval = TimeSpan.FromHours(12);

    public AppVersion Current { get; } = AppVersion.Current();

    [ObservableProperty] private UpdateInfo? _available;
    [ObservableProperty] private bool _showBanner;
    [ObservableProperty] private bool _isDownloading;
    [ObservableProperty] private double _downloadProgress;
    [ObservableProperty] private string _bannerText = "";
    [ObservableProperty] private bool _checkAutomatically = true;
    [ObservableProperty] private UpdateChannel _channel;
    /// <summary>False until the saved settings are read (off the UI thread, in <see cref="LoadAsync"/>).</summary>
    private bool _loaded;

    // A preview or beta build stays on its own channel until the user picks another.
    public UpdateViewModel() => _channel = Current.Channel;

    /// <summary>Reads the saved choices without saving them back.</summary>
    private void Apply(AppSettings settings)
    {
        _loaded = false;
        CheckAutomatically = settings.CheckForUpdates;
        Channel = settings.UpdateChannel ?? Current.Channel;
        _loaded = true;
    }

    /// <summary>The installed (MSI) app can be upgraded in place; a portable copy gets the release page instead.</summary>
    public static bool IsInstalled
    {
        get
        {
            var exe = Environment.ProcessPath;
            if (exe is null) return false;
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            return !string.IsNullOrEmpty(pf) && exe.StartsWith(Path.Combine(pf, "AzScope") + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
    }

    public string PrimaryActionText => IsInstalled && Available?.Msi is not null && Available.MsiChecksum is not null ? "Download and install…" : "Get it from GitHub";

    partial void OnAvailableChanged(UpdateInfo? value)
    {
        OnPropertyChanged(nameof(PrimaryActionText));
        BannerText = value is null ? "" : $"AzScope {value.Version.Display} is available. You have {Current.Display}.";
    }

    partial void OnCheckAutomaticallyChanged(bool value)
    {
        if (_loaded) Save(s => s.CheckForUpdates = value);
    }

    partial void OnChannelChanged(UpdateChannel value)
    {
        if (_loaded) Save(s => s.UpdateChannel = value);
        // An offer from the old channel may no longer apply.
        if (Available is { } a && a.Version.Channel > value) { Available = null; ShowBanner = false; }
    }

    /// <summary>Reads the saved switch and channel off the UI thread. Call once when the window has shown.</summary>
    public async Task LoadAsync()
    {
        try { Apply(await Task.Run(AppSettings.Load)); }
        catch { _loaded = true; }
    }

    /// <summary>The quiet check at start-up: honours the setting, the interval and a skipped version, and swallows every error.</summary>
    public async Task CheckOnStartupAsync()
    {
        try
        {
            var settings = await Task.Run(AppSettings.Load);
            if (!settings.CheckForUpdates) return;
            if (settings.LastUpdateCheck is { } last && DateTimeOffset.UtcNow - last < StartupInterval) return;
            var found = await FetchAsync();
            if (found is null || string.Equals(found.Version.ToString(), settings.SkippedUpdate, StringComparison.OrdinalIgnoreCase)) return;
            Available = found;
            ShowBanner = true;
        }
        catch { /* offline, GitHub rate limit or a proxy: say nothing at start-up */ }
    }

    /// <summary>The on-demand check. Returns a sentence for the user; a newer release also shows the banner.</summary>
    public async Task<string> CheckNowAsync()
    {
        try
        {
            var found = await FetchAsync();
            if (found is null) return $"AzScope {Current.Display} is the newest {ChannelName(Channel)} version.";
            Available = found;
            ShowBanner = true;
            return $"AzScope {found.Version.Display} is available.";
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
        {
            return "Couldn't reach GitHub to check for updates. Check your connection, or see " + UpdateChecker.ReleasesPage;
        }
    }

    private async Task<UpdateInfo?> FetchAsync()
    {
        var current = Current;
        var channel = Channel;
        var found = await Task.Run(async () =>
        {
            using var http = UpdateChecker.CreateHttpClient(current);
            return await new UpdateChecker(http).CheckAsync(current, channel).ConfigureAwait(false);
        });
        Save(s => s.LastUpdateCheck = DateTimeOffset.UtcNow);
        return found;
    }

    public void Skip()
    {
        if (Available is { } a) Save(s => s.SkippedUpdate = a.Version.ToString());
        ShowBanner = false;
    }

    public void Dismiss() => ShowBanner = false;

    public void OpenReleasePage() => OpenUrl(Available?.PageUrl ?? UpdateChecker.ReleasesPage);

    /// <summary>
    /// Downloads the MSI and verifies its SHA-256. Only then, and only if <paramref name="confirmInstall"/> says yes,
    /// starts Windows Installer on it (which asks for elevation itself) and returns true so the app can close.
    /// A portable copy, or a release without an MSI and checksum, opens the release page instead.
    /// </summary>
    private static LockedInstaller? _runningInstaller;

    public async Task<bool> DownloadAndInstallAsync(Func<UpdateInfo, bool> confirmInstall, Action<string> report)
    {
        if (Available is not { } update) return false;
        if (!IsInstalled || update.Msi is null || update.MsiChecksum is null) { OpenReleasePage(); return false; }
        if (IsDownloading) return false;
        IsDownloading = true;
        DownloadProgress = 0;
        try
        {
            var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AzScope", "Updates");
            var progress = new Progress<double>(p => DownloadProgress = p);   // created here, so reports arrive on the UI thread
            var current = Current;
            var (path, sha256) = await Task.Run(async () =>
            {
                using var http = UpdateChecker.CreateHttpClient(current);
                http.Timeout = TimeSpan.FromMinutes(10);
                var (msi, sha) = await new UpdateChecker(http).DownloadVerifiedMsiAsync(update, folder, progress).ConfigureAwait(false);
                // The checksum proves the file is intact; the signature proves it is ours, signed like this AzScope.exe.
                if (AzScope.App.Services.Authenticode.SameTrustedPublisher(msi, Environment.ProcessPath!) is { } why)
                {
                    try { File.Delete(msi); } catch { /* best effort */ }
                    throw new InvalidDataException(why + " It was deleted.");
                }
                return (msi, sha);
            });
            report($"Downloaded {Path.GetFileName(path)}: its SHA-256 and publisher signature match.");
            if (!confirmInstall(update)) { report($"The installer is saved in {folder}. Nothing was installed."); return false; }
            // The file sat in the user's own folder while the question was open. Lock it against changes, then check its
            // SHA-256 and publisher again through that lock, so what Windows Installer opens is what was verified.
            var locked = await Task.Run(() =>
            {
                var held = LockedInstaller.Open(path, sha256);
                if (AzScope.App.Services.Authenticode.SameTrustedPublisher(held.Path, Environment.ProcessPath!) is { } why)
                {
                    held.Dispose();
                    throw new InvalidDataException(why);
                }
                return held;
            });
            Process installer;
            try { installer = Process.Start(new ProcessStartInfo("msiexec.exe") { ArgumentList = { "/i", locked.Path }, UseShellExecute = true })!; }
            catch { locked.Dispose(); throw; }
            // Best effort: the lock lasts only while AzScope runs, and AzScope has to close so the installer can replace
            // it. Hold it a little longer (up to 20 seconds, or until msiexec stops) so Windows Installer has opened the
            // package before the lock goes. The publisher Windows shows on the administrator prompt is the backstop.
            _runningInstaller = locked;
            report("Windows Installer is starting. AzScope closes in a moment.");
            await Task.Run(() => { try { installer.WaitForExit(TimeSpan.FromSeconds(20)); } catch { /* already gone */ } });
            return true;
        }
        catch (Exception ex)
        {
            report("The update wasn't downloaded: " + ex.Message);
            return false;
        }
        finally { IsDownloading = false; }
    }

    /// <summary>Saves one change off the UI thread; Settings.Update serialises writers.</summary>
    private static void Save(Action<AppSettings> change) => _ = Task.Run(() => { try { AppSettings.Update(change); } catch { /* best effort */ } });

    public static string ChannelName(UpdateChannel c) => c switch { UpdateChannel.Beta => "beta", UpdateChannel.Preview => "preview", _ => "stable" };

    private static void OpenUrl(string url)
    {
        if (!url.StartsWith("https://github.com/", StringComparison.OrdinalIgnoreCase)) return;
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { /* no browser */ }
    }
}
