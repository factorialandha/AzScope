using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzScope.Core.Updates;

/// <summary>Which releases a user is offered. Each channel also sees the ones above it: preview sees beta and stable releases.</summary>
public enum UpdateChannel { Stable, Beta, Preview }

/// <summary>
/// An AzScope version as its release tag names it: <c>0.2.0</c> (stable), <c>0.2.0-beta.12</c> or <c>0.2.0-preview.57</c>.
/// The number after beta or preview is the CI run number, which both branches share, so it orders builds across them.
/// </summary>
public sealed partial record AppVersion(Version Core, UpdateChannel Channel, int Build) : IComparable<AppVersion>
{
    [GeneratedRegex(@"^v?(\d+)\.(\d+)\.(\d+)(?:-(preview|beta)\.(\d+))?(?:\+.*)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Pattern();

    public static AppVersion? TryParse(string? text)
    {
        var m = Pattern().Match(text?.Trim() ?? "");
        if (!m.Success) return null;
        // A number too big for an int is not a version: one odd tag must not stop the whole release list being read.
        static bool Num(Group g, out int n) => int.TryParse(g.Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out n);
        if (!Num(m.Groups[1], out var major) || !Num(m.Groups[2], out var minor) || !Num(m.Groups[3], out var patch)) return null;
        var core = new Version(major, minor, patch);
        if (!m.Groups[4].Success) return new(core, UpdateChannel.Stable, 0);
        var channel = m.Groups[4].Value.Equals("beta", StringComparison.OrdinalIgnoreCase) ? UpdateChannel.Beta : UpdateChannel.Preview;
        return Num(m.Groups[5], out var build) ? new(core, channel, build) : null;
    }

    public bool IsPrerelease => Channel != UpdateChannel.Stable;

    /// <summary>A stable release follows every beta and preview build of the same version; builds of one version order by run number.</summary>
    public int CompareTo(AppVersion? other)
    {
        if (other is null) return 1;
        var c = Core.CompareTo(other.Core);
        if (c != 0) return c;
        if (IsPrerelease != other.IsPrerelease) return IsPrerelease ? -1 : 1;
        return Build.CompareTo(other.Build);
    }

    public static bool operator >(AppVersion a, AppVersion b) => a.CompareTo(b) > 0;
    public static bool operator <(AppVersion a, AppVersion b) => a.CompareTo(b) < 0;

    public override string ToString() => IsPrerelease ? $"{Core.ToString(3)}-{Channel.ToString().ToLowerInvariant()}.{Build}" : Core.ToString(3);

    /// <summary>For people: "0.2.0", "0.2.0 beta 12", "0.2.0 preview 57".</summary>
    public string Display => IsPrerelease ? $"{Core.ToString(3)} {Channel.ToString().ToLowerInvariant()} {Build}" : Core.ToString(3);

    /// <summary>
    /// This build's version: CI stamps preview and beta builds' informational version as &lt;version&gt;-&lt;branch&gt;.&lt;run&gt;.
    /// A local build has none and counts as the stable release of its version.
    /// </summary>
    public static AppVersion Current(Assembly? assembly = null)
    {
        assembly ??= Assembly.GetEntryAssembly() ?? typeof(AppVersion).Assembly;
        var info = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        return TryParse(info) ?? new(assembly.GetName().Version is { } v ? new Version(v.Major, v.Minor, Math.Max(v.Build, 0)) : new Version(0, 0, 0), UpdateChannel.Stable, 0);
    }
}

/// <summary>A downloadable file on a release, with the checksum GitHub computed for it when it has one.</summary>
public sealed record ReleaseAsset(string Name, string Url, long Size, string? Sha256);

/// <summary>A release newer than the running build.</summary>
public sealed record UpdateInfo(AppVersion Version, string Tag, string Title, string PageUrl, DateTimeOffset? Published,
    ReleaseAsset? Msi, ReleaseAsset? MsiChecksum);

/// <summary>
/// Reads factorialandha/AzScope's GitHub Releases anonymously (no token, nothing about the user or Azure is sent)
/// and picks the newest release the user's channel allows. It never installs anything.
/// </summary>
public sealed class UpdateChecker(HttpClient http)
{
    public const string Repository = "factorialandha/AzScope";
    public static readonly string ReleasesPage = $"https://github.com/{Repository}/releases";
    private static readonly string ReleasesApi = $"https://api.github.com/repos/{Repository}/releases?per_page=30";
    /// <summary>A sanity cap on the installer's size, so a bad asset can't fill the disk.</summary>
    private const long MaxDownloadBytes = 500L * 1024 * 1024;

    /// <summary>An HttpClient set up for GitHub: a User-Agent (GitHub requires one) and a short timeout.</summary>
    public static HttpClient CreateHttpClient(AppVersion current)
    {
        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("AzScope", current.ToString()));
        return http;
    }

    /// <summary>The newest release on the channel that is newer than <paramref name="current"/>, or null when up to date.
    /// Throws when GitHub can't be reached; callers checking in the background swallow that.</summary>
    public async Task<UpdateInfo?> CheckAsync(AppVersion current, UpdateChannel channel, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, ReleasesApi);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        return Pick(json, current, channel);
    }

    /// <summary>Chooses from a GitHub "list releases" answer. Drafts and tags that aren't AzScope versions are ignored.</summary>
    public static UpdateInfo? Pick(string releasesJson, AppVersion current, UpdateChannel channel)
    {
        using var doc = JsonDocument.Parse(releasesJson);
        if (doc.RootElement.ValueKind != JsonValueKind.Array) return null;
        UpdateInfo? best = null;
        foreach (var r in doc.RootElement.EnumerateArray())
        {
            if (Bool(r, "draft")) continue;
            if (AppVersion.TryParse(Str(r, "tag_name")) is not { } v) continue;
            // Stable users get only releases (not pre-releases), beta users also betas, preview users everything.
            if (Bool(r, "prerelease") && !v.IsPrerelease) continue;
            if (v.Channel > channel) continue;
            if (!(v > current) || (best is not null && !(v > best.Version))) continue;
            ReleaseAsset? msi = null, sum = null;
            if (r.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
                foreach (var a in assets.EnumerateArray())
                {
                    var name = Str(a, "name") ?? "";
                    var asset = new ReleaseAsset(name, Str(a, "browser_download_url") ?? "", a.TryGetProperty("size", out var s) && s.TryGetInt64(out var n) ? n : 0,
                        Str(a, "digest") is { } d && d.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) ? d[7..].ToLowerInvariant() : null);
                    if (name.EndsWith(".msi", StringComparison.OrdinalIgnoreCase)) msi = asset;
                    else if (name.EndsWith(".msi.sha256", StringComparison.OrdinalIgnoreCase)) sum = asset;
                }
            if (msi is not null && sum is not null && !sum.Name.Equals(msi.Name + ".sha256", StringComparison.OrdinalIgnoreCase)) sum = null;
            var tag = Str(r, "tag_name")!;
            best = new UpdateInfo(v, tag, Str(r, "name") is { Length: > 0 } t ? t : "AzScope " + v.Display,
                Str(r, "html_url") is { } url && IsGitHub(url) ? url : $"{ReleasesPage}/tag/{Uri.EscapeDataString(tag)}",
                DateTimeOffset.TryParse(Str(r, "published_at"), out var p) ? p : null,
                msi is not null && IsGitHub(msi.Url) ? msi : null, sum is not null && IsGitHub(sum.Url) ? sum : null);
        }
        return best;
    }

    /// <summary>
    /// Downloads the release's MSI into <paramref name="folder"/> and checks its SHA-256 against the release's .sha256 file
    /// (and GitHub's own digest when it gives one). A file that doesn't match is deleted and this throws, so only a
    /// verified installer is ever returned. Nothing is run.
    /// </summary>
    public async Task<string> DownloadMsiAsync(UpdateInfo update, string folder, IProgress<double>? progress = null, CancellationToken ct = default) =>
        (await DownloadVerifiedMsiAsync(update, folder, progress, ct).ConfigureAwait(false)).Path;

    /// <summary>
    /// Downloads the MSI and checks its SHA-256, and also returns that SHA-256, so the file can be checked again
    /// (<see cref="LockedInstaller"/>) just before it runs.
    /// </summary>
    public async Task<(string Path, string Sha256)> DownloadVerifiedMsiAsync(UpdateInfo update, string folder, IProgress<double>? progress = null, CancellationToken ct = default)
    {
        if (update.Msi is not { } msi) throw new InvalidOperationException("This release has no installer to download.");
        if (update.MsiChecksum is not { } sumAsset) throw new InvalidOperationException("This release has no .sha256 checksum for its installer, so it isn't downloaded.");
        if (msi.Size > MaxDownloadBytes) throw new InvalidOperationException("The installer is larger than expected, so it isn't downloaded.");

        var sumText = await http.GetStringAsync(sumAsset.Url, ct).ConfigureAwait(false);
        var expected = ParseChecksum(sumText, msi.Name) ?? throw new InvalidDataException("The release's .sha256 file couldn't be read.");
        if (msi.Sha256 is { } digest && !digest.Equals(expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The release's .sha256 file and GitHub's checksum for the installer disagree, so it isn't downloaded.");

        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, Path.GetFileName(msi.Name));
        var partial = path + ".download";
        try
        {
            using (var response = await http.GetAsync(msi.Url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false))
            {
                response.EnsureSuccessStatusCode();
                var total = response.Content.Headers.ContentLength ?? msi.Size;
                await using var source = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using var target = new FileStream(partial, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[81920];
                long read = 0;
                int n;
                while ((n = await source.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    read += n;
                    if (read > MaxDownloadBytes) throw new InvalidDataException("The installer is larger than expected, so the download was stopped.");
                    sha.AppendData(buffer, 0, n);
                    await target.WriteAsync(buffer.AsMemory(0, n), ct).ConfigureAwait(false);
                    if (total > 0) progress?.Report(Math.Min(1, (double)read / total));
                }
                var actual = Convert.ToHexStringLower(sha.GetHashAndReset());
                if (!actual.Equals(expected, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("The downloaded installer doesn't match the release's SHA-256 checksum, so it was deleted.");
            }
            File.Move(partial, path, overwrite: true);
            return (path, expected.ToLowerInvariant());
        }
        catch
        {
            try { File.Delete(partial); } catch { /* best effort */ }
            throw;
        }
    }

    /// <summary>Reads a sha256sum-style line ("&lt;hex&gt;  name" or just "&lt;hex&gt;") for <paramref name="fileName"/>.</summary>
    public static string? ParseChecksum(string text, string fileName)
    {
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length < 64) continue;
            var hex = line[..64];
            if (!hex.All(Uri.IsHexDigit)) continue;
            var rest = line[64..].Trim().TrimStart('*');
            if (rest.Length == 0 || rest.Equals(fileName, StringComparison.OrdinalIgnoreCase)) return hex.ToLowerInvariant();
        }
        return null;
    }

    /// <summary>Only github.com addresses are opened or downloaded, whatever the API answer says.</summary>
    private static bool IsGitHub(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps
        && (u.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) || u.Host.Equals("objects.githubusercontent.com", StringComparison.OrdinalIgnoreCase));

    private static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
    private static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
}
