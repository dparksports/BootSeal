using System.Security.Cryptography;
using BootSeal.Core;

namespace BootSeal.Platform;

/// <summary>
/// Snapshots every file on the EFI System Partition. The ESP is a plain FAT32 volume
/// mountable by any elevated process - which is exactly why it must be watched: what
/// any admin can write, a bootkit will.
/// </summary>
public sealed class EspSource : IEspFileSource
{
    public IReadOnlyList<FileRecord> Snapshot()
    {
        ProcessUtil.RequireElevation("snapshot the EFI System Partition");

        var letter = VolumeMount.AcquireLetter();
        VolumeMount.MountEfi(letter);
        try
        {
            return SnapshotRoot($"{letter}:\\");
        }
        finally
        {
            try { VolumeMount.Unmount(letter); }
            catch
            {
                // Never let a failed unmount mask the snapshot result; the letter is re-picked next time.
            }
        }
    }

    internal static IReadOnlyList<FileRecord> SnapshotRoot(string root)
    {
        var files = new List<FileRecord>();
        var dir = new DirectoryInfo(root);
        if (!dir.Exists) throw new InvalidOperationException("EFI System Partition did not mount where expected.");

        foreach (var file in dir.EnumerateFiles("*", SearchOption.AllDirectories))
        {
            using var stream = file.OpenRead();
            string hash = Convert.ToHexString(SHA256.HashData(stream));
            // Normalization matches TcgLogParser.NormalizePath: lowercase, backslashes, no leading separator.
            var relative = Path.GetRelativePath(root, file.FullName).Replace('/', '\\').ToLowerInvariant();
            files.Add(new FileRecord(relative, file.Length, hash));
        }
        return files.OrderBy(f => f.Path, StringComparer.Ordinal).ToList();
    }
}
