using System.IO;

namespace BootSeal.Platform;

/// <summary>
/// Drive-letter management for mountvol. Hard-coding Z: (as SystemMonitor did) collides
/// with real mappings; instead we pick the first free letter from a small preferred set
/// and always hand it back.
/// </summary>
public static class VolumeMount
{
    private static readonly char[] Preferred = ['S', 'T', 'U', 'V', 'W', 'X'];

    public static char AcquireLetter()
    {
        var used = DriveInfo.GetDrives().Select(d => d.Name[0]).ToHashSet();
        foreach (var c in Preferred)
            if (!used.Contains(c)) return c;
        throw new InvalidOperationException("No free drive letter from S-X available to mount a hidden volume.");
    }

    public static void MountEfi(char letter) =>
        ProcessUtil.RunOrThrow("mountvol.exe", $"{letter}: /S", $"Mount the EFI System Partition on {letter}:");

    public static void MountVolume(char letter, string devicePath) =>
        ProcessUtil.RunOrThrow("mountvol.exe", $"{letter}: {devicePath}", $"Mount volume {devicePath} on {letter}:");

    public static void Unmount(char letter) =>
        ProcessUtil.RunOrThrow("mountvol.exe", $"{letter}: /D", $"Unmount {letter}:");
}
