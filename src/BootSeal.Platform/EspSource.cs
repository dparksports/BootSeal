using System.Security.Cryptography;
using BootSeal.Core;

namespace BootSeal.Platform;

/// <summary>
/// Snapshots every file on the EFI System Partition, optionally with per-file PE-structure
/// inspection, in a single mount. The ESP is a plain FAT32 volume mountable by any elevated
/// process - which is exactly why it must be watched: what any admin can write, a bootkit will.
/// </summary>
public sealed class EspSource : IEspFileSource, IEspDeepSource
{
    public IReadOnlyList<FileRecord> Snapshot() => Capture().Files;

    public EspSnapshotResult Capture()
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

    internal static EspSnapshotResult SnapshotRoot(string root)
    {
        var files = new List<FileRecord>();
        var inspections = new List<EspFileInspection>();
        var dir = new DirectoryInfo(root);
        if (!dir.Exists) throw new InvalidOperationException("EFI System Partition did not mount where expected.");

        foreach (var file in dir.EnumerateFiles("*", SearchOption.AllDirectories))
        {
            using var stream = file.OpenRead();
            string hash = Convert.ToHexString(SHA256.HashData(stream));

            // Normalization matches TcgLogParser.NormalizePath: lowercase, backslashes, no leading separator.
            var relative = Path.GetRelativePath(root, file.FullName).Replace('/', '\\').ToLowerInvariant();
            files.Add(new FileRecord(relative, file.Length, hash));

            // Boot-code candidates get a structural PE inspection. Windows boot binaries are
            // a few MB at most; skip anything huge to bound the mount window.
            var ext = System.IO.Path.GetExtension(file.Name).ToLowerInvariant();
            if ((ext == ".efi" || ext == ".dll") && file.Length > 0 && file.Length < 64 * OneMiB)
            {
                var bytes = System.IO.File.ReadAllBytes(file.FullName);
                inspections.Add(new EspFileInspection(relative, PeAnomaly.Inspect(bytes)));
            }
        }

        return new EspSnapshotResult(
            files.OrderBy(f => f.Path, StringComparer.Ordinal).ToList(),
            inspections.OrderBy(i => i.Path, StringComparer.Ordinal).ToList());
    }

    private const long OneMiB = 1024 * 1024;
}
