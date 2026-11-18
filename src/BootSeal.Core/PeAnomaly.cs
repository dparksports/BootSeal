namespace BootSeal.Core;

/// <summary>Structural inspection of one PE image found on a boot partition.</summary>
public sealed record PeInspection(
    bool IsPe,
    bool HasSecurityDirectory,          // Authenticode signature blob present (cert chain NOT validated)
    bool AnyWritableExecutableSection,  // IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE on any section - bootkit tell
    int NumberOfSections,
    int HeaderSizeOfImage)              // from optional header, sanity signal
{
    public static readonly PeInspection NotPe = new(false, false, false, 0, 0);
}

/// <summary>
/// Reads PE headers of boot-partition binaries and flags structural anomalies.
/// Microsoft-signed boot components are built with sane section permissions; a
/// writable+executable section in an ESP bootloader is the shape of a patched or
/// fabricated image even when file hashes have no baseline to compare against.
/// Signature-blob presence is checked, chain validation against db is roadmap.
/// </summary>
public static class PeAnomaly
{
    private const uint ImageScnMemWrite = 0x8000_0000;
    private const uint ImageScnMemExecute = 0x2000_0000;

    public static PeInspection Inspect(byte[] pe)
    {
        if (pe.Length < 0x40 || pe[0] != 'M' || pe[1] != 'Z') return PeInspection.NotPe;
        int eLfanew;
        try
        {
            eLfanew = BitConverter.ToInt32(pe, 0x3C);
        }
        catch { return PeInspection.NotPe; }
        if (eLfanew < 0 || eLfanew + 24 > pe.Length || pe[eLfanew] != 'P' || pe[eLfanew + 1] != 'E')
            return PeInspection.NotPe;

        int coff = eLfanew + 4;
        ushort numberOfSections = BitConverter.ToUInt16(pe, coff + 2);
        ushort sizeOfOptionalHeader = BitConverter.ToUInt16(pe, coff + 16);
        int optional = coff + 20;
        if (optional + sizeOfOptionalHeader > pe.Length || sectionTableEnd() > pe.Length)
            return PeInspection.NotPe;

        int sectionTableEnd() => optional + sizeOfOptionalHeader + numberOfSections * 40;

        ushort magic = BitConverter.ToUInt16(pe, optional);
        int certDirOffset = magic switch
        {
            0x10B => optional + 96 + 4 * 8,   // PE32 data directories
            0x20B => optional + 112 + 4 * 8,  // PE32+ data directories
            _ => -1,
        };
        if (certDirOffset < 0 || certDirOffset + 8 > pe.Length) return PeInspection.NotPe;

        uint certRva = BitConverter.ToUInt32(pe, certDirOffset);
        bool hasSecurityDirectory = certRva != 0;

        int sizeOfImage = BitConverter.ToInt32(pe, optional + 56);

        bool writableExecutable = false;
        int sectionTable = optional + sizeOfOptionalHeader;
        for (int i = 0; i < numberOfSections; i++)
        {
            int s = sectionTable + i * 40;
            if (s + 40 > pe.Length) break;
            uint characteristics = BitConverter.ToUInt32(pe, s + 36);
            if ((characteristics & ImageScnMemWrite) != 0 && (characteristics & ImageScnMemExecute) != 0)
                writableExecutable = true;
        }

        return new PeInspection(true, hasSecurityDirectory, writableExecutable, numberOfSections, sizeOfImage);
    }
}
