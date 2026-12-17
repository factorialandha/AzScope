using System.Security.Cryptography;
using System.Text;

namespace AzScope.Core.Model;

/// <summary>
/// Opt-in encryption at rest for snapshots and checkpoints (P1-6). Uses Windows DPAPI for the current user, so
/// only the same Windows account on the same machine can open the file; no key or password is ever stored.
/// Files start with a short marker so they open transparently and a plain JSON file is never mistaken for one.
/// </summary>
public static class SnapshotProtection
{
    private static readonly byte[] Marker = "AZAN-DPAPI-1\n"u8.ToArray();
    private static readonly byte[] Entropy = "AzureAnalyzer snapshot"u8.ToArray();

    public static bool IsSupported => OperatingSystem.IsWindows();

    public static bool IsProtected(byte[] data) => data.AsSpan().StartsWith(Marker);

    /// <summary>Reads only the header to tell whether a file on disk is encrypted.</summary>
    public static async Task<bool> IsProtectedFileAsync(string path, CancellationToken ct = default)
    {
        var head = new byte[Marker.Length];
        await using var f = File.OpenRead(path);
        int read = await f.ReadAtLeastAsync(head, head.Length, throwOnEndOfStream: false, ct);
        return read == head.Length && IsProtected(head);
    }

    public static byte[] Protect(string json)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Encrypted snapshots use Windows DPAPI and can only be written on Windows.");
        var cipher = ProtectedData.Protect(Encoding.UTF8.GetBytes(json), Entropy, DataProtectionScope.CurrentUser);
        return [.. Marker, .. cipher];
    }

    public static string Unprotect(byte[] data)
    {
        if (!IsProtected(data)) return Encoding.UTF8.GetString(data);
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("This snapshot is encrypted with Windows DPAPI. Open it on Windows, as the user who saved it.");
        try
        {
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(data[Marker.Length..], Entropy, DataProtectionScope.CurrentUser));
        }
        catch (CryptographicException)
        {
            throw new InvalidDataException("This snapshot is encrypted for another Windows user or machine. Only the account that saved it can open it.");
        }
    }

    public static async Task WriteAsync(string path, string json, bool encrypt, CancellationToken ct = default)
    {
        if (encrypt) await File.WriteAllBytesAsync(path, Protect(json), ct);
        else await File.WriteAllTextAsync(path, json, ct);
    }

    public static async Task<string> ReadAsync(string path, CancellationToken ct = default) =>
        Unprotect(await File.ReadAllBytesAsync(path, ct));
}
