using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using BootSeal.Core;

namespace BootSeal.Platform;

/// <summary>
/// Reads UEFI Secure Boot policy variables (SecureBoot, SetupMode, db, dbx) through
/// GetFirmwareEnvironmentVariableEx. Ported from SystemMonitor's UefiService with two
/// fixes: the retry buffer grows until the call succeeds (modern dbx blobs exceed the
/// old hard-coded 128 KB), and parse failures surface as errors instead of vanishing.
/// </summary>
public sealed class UefiVarSource : IUefiPolicySource
{
    private static readonly Guid GlobalVariable = new("8be4df61-93ca-11d2-aa0d-00e098032b8c");
    private static readonly Guid ImageSecurityDatabase = new("d719b2cb-3d3a-4596-a3bc-dad00e67656f");

    public UefiPolicyState Capture()
    {
        if (!PrivilegeManager.Enable("SeSystemEnvironmentPrivilege"))
            throw new UnauthorizedAccessException("Could not acquire SeSystemEnvironmentPrivilege; run elevated.");

        bool? secureBoot = ReadBoolVariable("SecureBoot", GlobalVariable);
        bool? setupMode = ReadBoolVariable("SetupMode", GlobalVariable);

        var dbBlob = ReadVariable("db", ImageSecurityDatabase)
            ?? throw new InvalidOperationException("UEFI db variable read returned nothing.");
        var dbx = ReadVariable("dbx", ImageSecurityDatabase);

        var dbParsed = EfiSignatureList.Parse(dbBlob);
        var dbxParsed = dbx is null
            ? new EfiSignatureList.ParseResult(0, [], [], [])
            : EfiSignatureList.Parse(dbx);

        return new UefiPolicyState(
            secureBoot,
            setupMode,
            dbParsed.Certificates.Select(c => c.Thumbprint).Order(StringComparer.Ordinal).ToList(),
            dbxParsed.TotalSignatures,
            Hash(dbx),
            Hash(dbBlob));
    }

    /// <summary>Raw dbx blob - lets the dbx-check command run brick-safety against actual hashes.</summary>
    public byte[]? ReadDbxRaw()
    {
        if (!PrivilegeManager.Enable("SeSystemEnvironmentPrivilege"))
            throw new UnauthorizedAccessException("Could not acquire SeSystemEnvironmentPrivilege; run elevated.");
        return ReadVariable("dbx", ImageSecurityDatabase);
    }

    private static bool? ReadBoolVariable(string name, Guid vendor)
    {
        var data = ReadVariable(name, vendor);
        if (data is null || data.Length == 0) return null;
        return data[0] != 0;
    }

    private static string Hash(byte[]? data) =>
        data is null ? string.Empty : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data));

    /// <summary>Grows the buffer until it fits - the modern dbx exceeds 128 KB, so no fixed cap.</summary>
    private static byte[]? ReadVariable(string name, Guid vendor)
    {
        int size = 8 * 1024;
        while (size <= 1024 * 1024)
        {
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                uint attributes;
                int result = NativeMethods.GetFirmwareEnvironmentVariableEx(
                    name, $"{{{vendor}}}", buffer, (uint)size, out attributes);
                if (result > 0)
                {
                    var data = new byte[result];
                    Marshal.Copy(buffer, data, 0, result);
                    return data;
                }
                int error = Marshal.GetLastWin32Error();
                if (error != 122 /* ERROR_INSUFFICIENT_BUFFER */)
                {
                    // 1 = file not found: the variable does not exist (e.g. dbx absent on
                    // Secure-Boot-off systems). Anything else is a real failure.
                    if (error == 1) return null;
                    throw new Win32Exception(error, $"GetFirmwareEnvironmentVariableEx('{name}') failed.");
                }
                size *= 4;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        throw new InvalidOperationException($"UEFI variable '{name}' exceeds the 1 MB read ceiling.");
    }

    private static class NativeMethods
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern int GetFirmwareEnvironmentVariableEx(
            string lpName, string lpGuid, IntPtr pBuffer, uint nSize, out uint pdwAttributes);
    }
}

/// <summary>Enables a single token privilege; equivalent of SystemMonitor's PrivilegeManager with a correct LUID layout.</summary>
public static class PrivilegeManager
{
    public static bool Enable(string privilegeName)
    {
        IntPtr token = IntPtr.Zero;
        try
        {
            if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(), 0x0028 /*TOKEN_QUERY|TOKEN_ADJUST_PRIVILEGES*/, out token))
                return false;
            if (!NativeMethods.LookupPrivilegeValue(null, privilegeName, out var luid))
                return false;

            var tp = new NativeMethods.TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = 0x00000002 /* SE_PRIVILEGE_ENABLED */,
            };
            if (!NativeMethods.AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                return false;
            return Marshal.GetLastWin32Error() == 0;
        }
        finally
        {
            if (token != IntPtr.Zero) NativeMethods.CloseHandle(token);
        }
    }

    private static class NativeMethods
    {
        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool LookupPrivilegeValue(string? systemName, string name, out Luid luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool AdjustTokenPrivileges(
            IntPtr tokenHandle, bool disableAll, ref TOKEN_PRIVILEGES newState,
            uint bufferLength, IntPtr previousState, IntPtr returnLength);

        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr handle);

        [StructLayout(LayoutKind.Sequential)]
        public struct Luid
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public Luid Luid;
            public uint Attributes;
        }
    }
}
