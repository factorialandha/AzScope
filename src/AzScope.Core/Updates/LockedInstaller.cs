using System.Security.Cryptography;

namespace AzScope.Core.Updates;

/// <summary>
/// A downloaded installer, held open so nothing can change it between the last check and the moment it runs. The
/// download folder is the user's own, so between "verified" and "the user clicked Install" another process running as
/// the user could swap the file. Opening it for reading while denying writers (which also blocks delete and rename on
/// Windows) and hashing it again through that same handle closes that gap: what was hashed is what stays on disk for
/// as long as this object lives. Keep it until the process exits, so Windows Installer opens the file while it is held.
/// </summary>
public sealed class LockedInstaller : IDisposable
{
    private readonly FileStream _held;

    public string Path { get; }

    private LockedInstaller(string path, FileStream held) { Path = path; _held = held; }

    /// <summary>Locks the file against changes and checks it still has the SHA-256 that was verified at download.</summary>
    /// <exception cref="InvalidDataException">The file changed since it was verified. It is not safe to run.</exception>
    public static LockedInstaller Open(string path, string expectedSha256)
    {
        // FileShare.Read: others (Windows Installer, the signature check) may read; nobody may write, delete or replace.
        var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            var actual = Convert.ToHexStringLower(SHA256.HashData(held));
            if (!actual.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The downloaded installer changed after it was verified, so it wasn't started.");
            return new LockedInstaller(path, held);
        }
        catch
        {
            held.Dispose();
            throw;
        }
    }

    public void Dispose() => _held.Dispose();
}
