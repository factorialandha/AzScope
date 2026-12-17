using System.Net;
using System.Security.Cryptography;
using System.Text;
using AzScope.Core.Updates;

namespace AzScope.Core.Tests;

public class UpdateCheckerTests
{
    private static AppVersion V(string s) => AppVersion.TryParse(s)!;

    [Theory]
    [InlineData("0.2.0", "0.2.0", UpdateChannel.Stable, 0)]
    [InlineData("v0.2.0", "0.2.0", UpdateChannel.Stable, 0)]
    [InlineData("v0.2.0-preview.57", "0.2.0-preview.57", UpdateChannel.Preview, 57)]
    [InlineData("0.2.0-beta.12+abc123", "0.2.0-beta.12", UpdateChannel.Beta, 12)]
    [InlineData("0.2.0+5b80e0b", "0.2.0", UpdateChannel.Stable, 0)]
    public void Parses_tags_and_informational_versions(string text, string normal, UpdateChannel channel, int build)
    {
        var v = V(text);
        Assert.Equal(normal, v.ToString());
        Assert.Equal(channel, v.Channel);
        Assert.Equal(build, v.Build);
    }

    [Theory]
    [InlineData("latest")]
    [InlineData("v0.2")]
    [InlineData("v0.2.0-rc.1")]
    [InlineData("")]
    public void Ignores_other_tags(string text) => Assert.Null(AppVersion.TryParse(text));

    [Fact]
    public void Orders_by_version_then_release_then_run_number()
    {
        Assert.True(V("0.2.1-preview.3") > V("0.2.0"));
        Assert.True(V("0.2.0") > V("0.2.0-preview.200"));
        Assert.True(V("0.2.0-beta.61") > V("0.2.0-preview.60"));   // beta and preview share CI run numbers
        Assert.True(V("0.2.0-preview.62") > V("0.2.0-beta.61"));
        Assert.False(V("0.2.0") > V("0.2.0"));
    }

    private static string Release(string tag, bool prerelease, bool draft = false, bool assets = true) => $$"""
        {"tag_name":"{{tag}}","name":"AzScope {{tag}}","prerelease":{{(prerelease ? "true" : "false")}},"draft":{{(draft ? "true" : "false")}},
         "html_url":"https://github.com/factorialandha/AzScope/releases/tag/{{tag}}","published_at":"2026-12-17T16:00:00Z",
         "assets":[{{(assets ? $$"""
           {"name":"AzScope-0.2.0-x64.msi","size":100,"digest":"sha256:{{new string('a', 64)}}","browser_download_url":"https://github.com/factorialandha/AzScope/releases/download/{{tag}}/AzScope-0.2.0-x64.msi"},
           {"name":"AzScope-0.2.0-x64.msi.sha256","size":90,"browser_download_url":"https://github.com/factorialandha/AzScope/releases/download/{{tag}}/AzScope-0.2.0-x64.msi.sha256"},
           {"name":"AzScope-0.2.0-x64-portable.zip","size":100,"browser_download_url":"https://github.com/factorialandha/AzScope/releases/download/{{tag}}/AzScope-0.2.0-x64-portable.zip"}
           """ : "")}}]}
        """;

    private static readonly string Releases = "[" + string.Join(",",
        Release("v0.2.1-preview.80", true),
        Release("v0.2.1-beta.75", true),
        Release("v0.2.1", false, draft: true),
        Release("v0.2.0", false),
        Release("v0.2.0-preview.60", true)) + "]";

    [Theory]
    [InlineData(UpdateChannel.Stable, "0.1.9", "0.2.0")]
    [InlineData(UpdateChannel.Beta, "0.1.9", "0.2.1-beta.75")]
    [InlineData(UpdateChannel.Preview, "0.1.9", "0.2.1-preview.80")]
    [InlineData(UpdateChannel.Preview, "0.2.0-preview.10", "0.2.1-preview.80")]
    [InlineData(UpdateChannel.Stable, "0.2.0-preview.10", "0.2.0")]   // a preview user who switches to stable gets the release
    public void Picks_the_newest_release_the_channel_allows(UpdateChannel channel, string current, string expected)
    {
        var pick = UpdateChecker.Pick(Releases, V(current), channel);
        Assert.NotNull(pick);
        Assert.Equal(expected, pick!.Version.ToString());
        Assert.Equal("AzScope-0.2.0-x64.msi", pick.Msi!.Name);
        Assert.Equal("AzScope-0.2.0-x64.msi.sha256", pick.MsiChecksum!.Name);
        Assert.Equal(new string('a', 64), pick.Msi.Sha256);
    }

    [Theory]
    [InlineData(UpdateChannel.Stable, "0.2.0")]
    [InlineData(UpdateChannel.Preview, "0.2.1-preview.80")]
    [InlineData(UpdateChannel.Stable, "0.3.0")]
    public void Up_to_date_returns_null(UpdateChannel channel, string current) =>
        Assert.Null(UpdateChecker.Pick(Releases, V(current), channel));

    [Fact]
    public void Drafts_are_never_offered() =>
        Assert.Equal("0.2.0", UpdateChecker.Pick(Releases, V("0.1.0"), UpdateChannel.Stable)!.Version.ToString());

    [Fact]
    public void Assets_outside_github_are_dropped()
    {
        var json = "[" + Release("v0.3.0", false).Replace("https://github.com/factorialandha/AzScope/releases/download", "https://evil.example/x") + "]";
        var pick = UpdateChecker.Pick(json, V("0.2.0"), UpdateChannel.Stable)!;
        Assert.Null(pick.Msi);
        Assert.StartsWith("https://github.com/", pick.PageUrl);
    }

    [Fact]
    public void Reads_sha256sum_lines()
    {
        var hex = new string('B', 64);
        Assert.Equal(hex.ToLowerInvariant(), UpdateChecker.ParseChecksum($"{hex}  AzScope-0.2.0-x64.msi\n", "AzScope-0.2.0-x64.msi"));
        Assert.Equal(hex.ToLowerInvariant(), UpdateChecker.ParseChecksum($"{hex} *AzScope-0.2.0-x64.msi", "AzScope-0.2.0-x64.msi"));
        Assert.Equal(hex.ToLowerInvariant(), UpdateChecker.ParseChecksum(hex, "AzScope-0.2.0-x64.msi"));
        Assert.Null(UpdateChecker.ParseChecksum($"{hex}  other.msi", "AzScope-0.2.0-x64.msi"));
        Assert.Null(UpdateChecker.ParseChecksum("not a checksum", "AzScope-0.2.0-x64.msi"));
    }

    private sealed class FakeHandler(Dictionary<string, byte[]> files) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(files.TryGetValue(request.RequestUri!.ToString(), out var body)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
    }

    private static (UpdateInfo update, Dictionary<string, byte[]> files) Download(byte[] msi, string checksum, string? digest)
    {
        const string msiUrl = "https://github.com/factorialandha/AzScope/releases/download/v0.3.0/AzScope-0.3.0-x64.msi";
        var update = new UpdateInfo(V("0.3.0"), "v0.3.0", "AzScope 0.3.0", "https://github.com/factorialandha/AzScope/releases/tag/v0.3.0", null,
            new ReleaseAsset("AzScope-0.3.0-x64.msi", msiUrl, msi.Length, digest),
            new ReleaseAsset("AzScope-0.3.0-x64.msi.sha256", msiUrl + ".sha256", 90, null));
        return (update, new() { [msiUrl] = msi, [msiUrl + ".sha256"] = Encoding.ASCII.GetBytes($"{checksum}  AzScope-0.3.0-x64.msi\n") });
    }

    [Fact]
    public async Task Download_keeps_a_file_whose_sha256_matches()
    {
        var msi = Encoding.ASCII.GetBytes("pretend installer");
        var hash = Convert.ToHexStringLower(SHA256.HashData(msi));
        var (update, files) = Download(msi, hash, hash);
        var folder = Path.Combine(Path.GetTempPath(), "azscope-update-" + Guid.NewGuid().ToString("N"));
        try
        {
            var path = await new UpdateChecker(new HttpClient(new FakeHandler(files))).DownloadMsiAsync(update, folder);
            Assert.Equal(msi, await File.ReadAllBytesAsync(path));
        }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
    }

    [Fact]
    public async Task The_installer_is_locked_and_rechecked_before_it_runs()
    {
        var msi = Encoding.ASCII.GetBytes("pretend installer");
        var hash = Convert.ToHexStringLower(SHA256.HashData(msi));
        var (update, files) = Download(msi, hash, hash);
        var folder = Path.Combine(Path.GetTempPath(), "azscope-update-" + Guid.NewGuid().ToString("N"));
        try
        {
            var (path, sha) = await new UpdateChecker(new HttpClient(new FakeHandler(files))).DownloadVerifiedMsiAsync(update, folder);
            Assert.Equal(hash, sha);
            using (var locked = LockedInstaller.Open(path, sha))
            {
                // While it is held nothing can swap the file, and a reader (Windows Installer) still gets in.
                // Windows enforces the share mode; on Linux, where the tests also run, it is only advisory.
                if (OperatingSystem.IsWindows()) Assert.ThrowsAny<IOException>(() => File.WriteAllText(path, "swapped"));
                using var reader = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                Assert.Equal(msi.Length, reader.Length);
            }
            // Swapped while the "Install it now?" question was open: the recheck refuses it, and releases the file.
            File.WriteAllText(path, "swapped installer");
            var ex = Assert.Throws<InvalidDataException>(() => LockedInstaller.Open(path, sha));
            Assert.Contains("changed after it was verified", ex.Message);
            File.Delete(path);
        }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
    }

    [Fact]
    public async Task Download_deletes_a_file_whose_sha256_differs()
    {
        var msi = Encoding.ASCII.GetBytes("tampered installer");
        var (update, files) = Download(msi, new string('0', 64), null);
        var folder = Path.Combine(Path.GetTempPath(), "azscope-update-" + Guid.NewGuid().ToString("N"));
        try
        {
            await Assert.ThrowsAsync<InvalidDataException>(() => new UpdateChecker(new HttpClient(new FakeHandler(files))).DownloadMsiAsync(update, folder));
            Assert.Empty(Directory.GetFiles(folder));
        }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
    }

    [Fact]
    public async Task Download_refuses_when_the_checksum_file_and_github_disagree()
    {
        var msi = Encoding.ASCII.GetBytes("pretend installer");
        var (update, files) = Download(msi, Convert.ToHexStringLower(SHA256.HashData(msi)), new string('1', 64));
        var folder = Path.Combine(Path.GetTempPath(), "azscope-update-" + Guid.NewGuid().ToString("N"));
        await Assert.ThrowsAsync<InvalidDataException>(() => new UpdateChecker(new HttpClient(new FakeHandler(files))).DownloadMsiAsync(update, folder));
        Assert.False(Directory.Exists(folder));
    }
}
