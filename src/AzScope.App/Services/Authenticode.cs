using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace AzScope.App.Services;

/// <summary>
/// Checks who signed a file. A matching SHA-256 only proves the installer arrived intact from the release; this proves
/// it was signed by the same publisher as the running AzScope.exe, with a signature Windows trusts.
/// </summary>
internal static class Authenticode
{
    /// <summary>
    /// Null when <paramref name="file"/> has a valid Authenticode signature whose signer is the same publisher as
    /// <paramref name="reference"/>'s; otherwise why not. Compares the certificate subject, not the thumbprint, because
    /// the signing service issues short-lived certificates that change between builds.
    /// </summary>
    public static string? SameTrustedPublisher(string file, string reference)
    {
        if (Signer(reference) is not { } ours) return "This copy of AzScope isn't signed, so a downloaded installer can't be matched to it.";
        if (!IsTrusted(file)) return "The installer's digital signature isn't valid or isn't trusted by Windows.";
        if (Signer(file) is not { } theirs) return "The installer isn't signed.";
        return string.Equals(ours.Subject, theirs.Subject, StringComparison.Ordinal)
            ? null
            : $"The installer is signed by \"{theirs.GetNameInfo(X509NameType.SimpleName, false)}\", not by AzScope's publisher \"{ours.GetNameInfo(X509NameType.SimpleName, false)}\".";
    }

    private static X509Certificate2? Signer(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // reads the Authenticode signer of a signed file; there is no loader replacement for this
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            return new X509Certificate2(cert);
        }
        catch { return null; }
    }

    private static bool IsTrusted(string path)
    {
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        var filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, filePtr, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = filePtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
            };
            var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            var result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            return result == 0;
        }
        catch { return false; }
        finally { Marshal.FreeHGlobal(filePtr); }
    }

    private static Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint WTD_UI_NONE = 2, WTD_REVOKE_NONE = 0, WTD_CHOICE_FILE = 1, WTD_STATEACTION_VERIFY = 1, WTD_STATEACTION_CLOSE = 2;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    // System32 only: a portable copy run from Downloads must not load a planted wintrust.dll from its own folder.
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
}
