using System.IO;
using System.Text.Json;
using AzScope.Core.Auth;

namespace AzScope.App.Services;

/// <summary>Per-user preferences. Never holds tokens or secrets (those stay in the OS credential store).</summary>
public sealed class Settings
{
    public ThemeChoice Theme { get; set; } = ThemeChoice.System;
    public AuthMode AuthMode { get; set; } = AuthMode.Auto;
    public string? TenantId { get; set; }
    public string? LastSubscriptionId { get; set; }
    public string? PublicClientId { get; set; }
    public bool IncludeEffectiveState { get; set; }
    public bool FollowReferences { get; set; }
    /// <summary>Read Azure role assignments (the Access tab) after the network scan.</summary>
    public bool IncludeAccess { get; set; } = true;
    /// <summary>Save snapshots encrypted with Windows DPAPI for this user. Off by default.</summary>
    public bool EncryptSnapshots { get; set; }
    /// <summary>Guardrail rule ids the user turned off. Hiding a rule changes only the view and the export.</summary>
    public List<string> GuardrailsOff { get; set; } = [];
    /// <summary>How the network diagram arranges subscriptions: Auto, hub and spoke, or columns.</summary>
    public AzScope.Core.Layout.DiagramArrangement DiagramArrangement { get; set; }
    /// <summary>Look for a newer AzScope on GitHub at start-up (at most twice a day). Checking never installs anything.</summary>
    public bool CheckForUpdates { get; set; } = true;
    /// <summary>Which releases to offer. Null follows the build: a preview or beta build stays on its channel, others get stable.</summary>
    public AzScope.Core.Updates.UpdateChannel? UpdateChannel { get; set; }
    public DateTimeOffset? LastUpdateCheck { get; set; }
    /// <summary>A version the user chose to skip: start-up checks don't offer it again (a newer one still shows).</summary>
    public string? SkippedUpdate { get; set; }

    private const string SettingsFolder = "AzScope";
    /// <summary>Where settings lived before the product was renamed: read once if the new file doesn't exist yet.</summary>
    private const string LegacySettingsFolder = "AzureAnalyzer";

    private static string PathIn(string folder) => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), folder, "settings.json");

    private static string PathName => PathIn(SettingsFolder);

    /// <summary>One writer at a time: a load-change-save from one background task can't lose another's change.</summary>
    private static readonly object FileLock = new();

    /// <summary>Loads, changes and saves the settings as one step, under the same lock as every other save.
    /// Call it off the UI thread (it touches the disk).</summary>
    public static void Update(Action<Settings> change)
    {
        lock (FileLock)
        {
            var settings = Load();
            change(settings);
            settings.Save();
        }
    }

    public static Settings Load()
    {
        lock (FileLock) return LoadUnlocked();
    }

    private static Settings LoadUnlocked()
    {
        try
        {
            var path = File.Exists(PathName) ? PathName : PathIn(LegacySettingsFolder);
            return File.Exists(path) ? JsonSerializer.Deserialize<Settings>(File.ReadAllText(path)) ?? new() : new();
        }
        catch { return new(); }
    }

    public void Save()
    {
        lock (FileLock) SaveUnlocked();
    }

    private void SaveUnlocked()
    {
        try
        {
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(PathName)!);
            File.WriteAllText(PathName, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { /* preferences are best-effort */ }
    }
}
