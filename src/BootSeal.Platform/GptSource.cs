using System.Management;
using System.Security.Cryptography;
using System.Text;
using BootSeal.Core;

namespace BootSeal.Platform;

/// <summary>
/// Reads the GPT partition table straight off the boot disk with raw sector reads.
/// No DeviceIoControl struct marshaling - the table layout is well documented and
/// parsing it by hand keeps the dependency surface to a FileStream.
/// Detects MSR-size changes, unexpected partitions, and repartitioning generally.
/// </summary>
public sealed class GptSource : IGptSource
{
    public GptLayout? Capture()
    {
        ProcessUtil.RequireElevation("read the GPT partition table");

        int diskNumber = ResolveBootDisk();
        int sectorSize = ResolveSectorSize(diskNumber);

        using var disk = File.Open($@"\\.\PhysicalDrive{diskNumber}", FileMode.Open, FileAccess.Read, FileShare.ReadWrite);

        // GPT header lives at LBA 1.
        disk.Position = sectorSize;
        Span<byte> header = stackalloc byte[512];
        ReadExact(disk, header);

        if (Encoding.ASCII.GetString(header.Slice(0, 8)) != "EFI PART")
            throw new InvalidDataException($"PhysicalDrive{diskNumber} has no GPT header at LBA1 - BootSeal targets UEFI/GPT systems.");

        ulong entryLba = BitConverter.ToUInt64(header.Slice(72, 8));
        int entryCount = BitConverter.ToInt32(header.Slice(80, 4));
        int entrySize = BitConverter.ToInt32(header.Slice(84, 4));

        if (entryCount is < 1 or > 512 || entrySize is < 64 or > 4096)
            throw new InvalidDataException($"Implausible GPT geometry ({entryCount} entries x {entrySize} bytes).");

        disk.Position = checked((long)entryLba * sectorSize);
        var table = new byte[entryCount * entrySize];
        ReadExact(disk, table);

        var partitions = new List<GptPartition>();
        var canonical = new StringBuilder();
        for (int i = 0; i < entryCount; i++)
        {
            int offset = i * entrySize;
            var typeGuid = new Guid(table.AsSpan(offset, 16));
            if (typeGuid == Guid.Empty) continue; // unused slot

            ulong firstLba = BitConverter.ToUInt64(table, offset + 32);
            ulong lastLba = BitConverter.ToUInt64(table, offset + 40);
            string name = Encoding.Unicode.GetString(table, offset + 56, 72).TrimEnd('\0');
            string type = typeGuid.ToString();

            partitions.Add(new GptPartition(partitions.Count + 1, firstLba, lastLba, type, name));
            canonical.Append($"{type}|{firstLba}|{lastLba}|{name};");
        }

        string layoutHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString())));
        return new GptLayout(layoutHash, partitions, sectorSize);
    }

    private static int ResolveBootDisk()
    {
        using var searcher = new ManagementObjectSearcher(
            "SELECT DiskIndex FROM Win32_DiskPartition WHERE BootPartition = TRUE");
        foreach (var obj in searcher.Get())
            return Convert.ToInt32(obj["DiskIndex"]);
        return 0; // fall back to the first disk
    }

    private static int ResolveSectorSize(int diskNumber)
    {
        using var searcher = new ManagementObjectSearcher(
            $"SELECT BytesPerSector FROM Win32_DiskDrive WHERE Index = {diskNumber}");
        foreach (var obj in searcher.Get())
            return Convert.ToInt32(obj["BytesPerSector"]);
        return 512;
    }

    private static void ReadExact(FileStream stream, Span<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int read = stream.Read(buffer[total..]);
            if (read == 0) throw new EndOfStreamException("Unexpected end of disk while reading the GPT.");
            total += read;
        }
    }
}
