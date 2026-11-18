namespace BootSeal.Tests;

/// <summary>
/// Builds minimal but structurally valid PE32+ images for the PE tests: DOS header,
/// PE signature, COFF header, optional header with 16 data directories, one section,
/// optional certificate-style overlay.
/// </summary>
internal static class TestPeBuilder
{
    public const uint CharacteristicsReadWriteExecute = 0xE000_0020; // CNT_CODE | MEM_READ | MEM_WRITE | MEM_EXECUTE
    public const uint CharacteristicsReadExecute = 0x6000_0020;      // CNT_CODE | MEM_READ | MEM_EXECUTE

    public static byte[] Build(
        ushort checksum = 0x1234,
        byte[]? section = null,
        byte[]? overlay = null,
        uint sectionCharacteristics = CharacteristicsReadExecute,
        bool withCertificateDirectory = false)
    {
        const int dosSize = 0x80;
        const int peOff = 0x80;
        const int coffOff = peOff + 4;    // 0x84
        const int optOff = coffOff + 20;  // 0x98
        const int optSize = 240;          // PE32+ full optional header
        const int secOff = optOff + optSize; // 0x188
        const int dataOff = 0x200;

        section ??= Enumerable.Range(0, 0x100).Select(i => (byte)(i & 0xFF)).ToArray();
        int total = dataOff + section.Length + (overlay?.Length ?? 0);
        var pe = new byte[total];

        pe[0] = (byte)'M';
        pe[1] = (byte)'Z';
        BitConverter.GetBytes(dosSize).CopyTo(pe, 0x3C); // e_lfanew

        pe[peOff] = (byte)'P';
        pe[peOff + 1] = (byte)'E';

        BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, coffOff + 0);       // machine
        BitConverter.GetBytes((ushort)1).CopyTo(pe, coffOff + 2);            // numberOfSections
        BitConverter.GetBytes((ushort)optSize).CopyTo(pe, coffOff + 16);     // sizeOfOptionalHeader
        BitConverter.GetBytes((ushort)0x0022).CopyTo(pe, coffOff + 18);      // characteristics

        BitConverter.GetBytes((ushort)0x20B).CopyTo(pe, optOff + 0);         // PE32+ magic
        BitConverter.GetBytes(checksum).CopyTo(pe, optOff + 64);             // CheckSum
        int certDir = optOff + 112 + 4 * 8;                                  // Security directory (index 4)
        if (withCertificateDirectory)
        {
            BitConverter.GetBytes((uint)(dataOff + section.Length)).CopyTo(pe, certDir + 0);     // RVA
            BitConverter.GetBytes((uint)(overlay?.Length ?? 0)).CopyTo(pe, certDir + 4);         // size
        }

        ".text"u8.CopyTo(pe.AsSpan(secOff));
        BitConverter.GetBytes((uint)sectionCharacteristics).CopyTo(pe, secOff + 36); // Characteristics
        BitConverter.GetBytes((uint)section.Length).CopyTo(pe, secOff + 16);         // SizeOfRawData
        BitConverter.GetBytes((uint)dataOff).CopyTo(pe, secOff + 20);                // PointerToRawData

        section.CopyTo(pe, dataOff);
        if (overlay is not null) overlay.CopyTo(pe, dataOff + section.Length);
        return pe;
    }
}
