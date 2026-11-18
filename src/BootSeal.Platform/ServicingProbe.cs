using System.Management;
using BootSeal.Core;
using Microsoft.Win32;

namespace BootSeal.Platform;

/// <summary>
/// Windows servicing context used to correlate boot-file drift with update activity:
/// KB ids from Win32_QuickFixEngineering (locale-free) and the current UBR from the
/// registry. A boot-file change right after known updates is boring; the same change
/// with no servicing activity is not.
/// </summary>
public sealed class ServicingProbe : IServicingProbe
{
    public int? CurrentUbr()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        return Convert.ToInt32(key?.GetValue("UBR") ?? 0) switch
        {
            0 => null,
            var value => value,
        };
    }

    public IReadOnlyList<string> RecentKbIds(int days)
    {
        var cutoff = DateTime.Now.AddDays(-days);
        var ids = new List<string>();
        using var searcher = new ManagementObjectSearcher(
            "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering");
        foreach (var obj in searcher.Get())
        {
            var installed = obj["InstalledOn"] as DateTime?;
            var id = obj["HotFixID"] as string;
            if (installed is null || id is null) continue; // some entries carry no date - skip rather than mis-correlate
            if (installed.Value >= cutoff) ids.Add(id);
        }
        return ids.Order().ToList();
    }
}

/// <summary>Detects the Windows PE preinstallation environment (no running OS to fully trust).</summary>
public static class OfflineContext
{
    public static bool IsWinPe()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\MiniNT");
            return key is not null; // MiniNT exists only under WinPE
        }
        catch
        {
            return false;
        }
    }
}
