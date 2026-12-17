using System.Text;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class SnapshotProtectionTests
{
    [Fact]
    public async Task Plain_snapshots_still_save_and_open()
    {
        var path = Path.GetTempFileName();
        try
        {
            await SampleEstate.Create().SaveAsync(path);
            Assert.StartsWith("{", await File.ReadAllTextAsync(path));
            Assert.NotEmpty((await Snapshot.LoadAsync(path)).Inventory.VirtualNetworks);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Encrypted_snapshot_round_trips_on_windows_and_holds_no_plain_text()
    {
        var path = Path.GetTempFileName();
        try
        {
            if (!SnapshotProtection.IsSupported)
            {
                await Assert.ThrowsAsync<PlatformNotSupportedException>(() => SampleEstate.Create().SaveAsync(path, encrypt: true));
                return;
            }
            await SampleEstate.Create().SaveAsync(path, encrypt: true);
            var bytes = await File.ReadAllBytesAsync(path);
            Assert.True(SnapshotProtection.IsProtected(bytes));
            Assert.DoesNotContain("vnet-app-prod", Encoding.UTF8.GetString(bytes));
            Assert.NotEmpty((await Snapshot.LoadAsync(path)).Inventory.VirtualNetworks);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void An_encrypted_file_off_windows_gives_a_clear_message()
    {
        if (SnapshotProtection.IsSupported) return;
        var data = Encoding.UTF8.GetBytes("AZAN-DPAPI-1\nxxxx");
        var ex = Assert.Throws<PlatformNotSupportedException>(() => SnapshotProtection.Unprotect(data));
        Assert.Contains("Windows", ex.Message);
    }
}

public class SnapshotProtectionHeaderTests
{
    [Fact]
    public async Task The_header_check_tells_encrypted_files_from_plain_ones()
    {
        var dir = Directory.CreateTempSubdirectory("azscope-hdr").FullName;
        var plain = Path.Combine(dir, "plain.json");
        var enc = Path.Combine(dir, "enc.json");
        var tiny = Path.Combine(dir, "tiny.json");
        await File.WriteAllTextAsync(plain, "{\"meta\":{}}");
        await File.WriteAllBytesAsync(enc, [.. "AZAN-DPAPI-1\n"u8.ToArray(), 1, 2, 3]);
        await File.WriteAllTextAsync(tiny, "{}");
        Assert.False(await AzScope.Core.Model.SnapshotProtection.IsProtectedFileAsync(plain));
        Assert.True(await AzScope.Core.Model.SnapshotProtection.IsProtectedFileAsync(enc));
        Assert.False(await AzScope.Core.Model.SnapshotProtection.IsProtectedFileAsync(tiny));
        Directory.Delete(dir, true);
    }
}
