using System.Text;
using BootSeal.Core;
using Xunit;

namespace BootSeal.Tests;

public class PeImageHashTests
{
    /// <summary>
    /// Builds a minimal but structurally valid PE32+ image: DOS header, PE signature,
    /// COFF header, PE32+ optional header with 16 data directories, one .text section,
    /// and an optional certificate-style overlay after the sections.
    /// </summary>
    private static byte[] BuildPe(ushort checksum = 0x1234, byte[]? section = null, byte[]? overlay = null)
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
        BitConverter.GetBytes((uint)(dataOff + section.Length)).CopyTo(pe, certDir + 0);     // RVA
        BitConverter.GetBytes((uint)(overlay?.Length ?? 0)).CopyTo(pe, certDir + 4);         // size

        ".text"u8.CopyTo(pe.AsSpan(secOff));
        BitConverter.GetBytes((uint)section.Length).CopyTo(pe, secOff + 16); // SizeOfRawData
        BitConverter.GetBytes((uint)dataOff).CopyTo(pe, secOff + 20);        // PointerToRawData

        section.CopyTo(pe, dataOff);
        if (overlay is not null) overlay.CopyTo(pe, dataOff + section.Length);
        return pe;
    }

    [Fact]
    public void Hash_IsDeterministic()
    {
        var a = PeImageHash.ComputeSha256(BuildPe());
        var b = PeImageHash.ComputeSha256(BuildPe());
        Assert.Equal(a, b);
    }

    [Fact]
    public void CheckSumField_DoesNotAffectHash()
    {
        var a = PeImageHash.ComputeSha256(BuildPe(checksum: 0x1234));
        var b = PeImageHash.ComputeSha256(BuildPe(checksum: 0xBEEF));
        Assert.Equal(a, b);
    }

    [Fact]
    public void CertificateOverlay_DoesNotAffectHash()
    {
        var a = PeImageHash.ComputeSha256(BuildPe());
        var b = PeImageHash.ComputeSha256(BuildPe(overlay: Encoding.ASCII.GetBytes("this would be a signature blob")));
        Assert.Equal(a, b);
    }

    [Fact]
    public void SectionContentChange_ChangesHash()
    {
        var a = PeImageHash.ComputeSha256(BuildPe());
        var b = PeImageHash.ComputeSha256(BuildPe(section: Enumerable.Repeat((byte)0xAB, 0x100).ToArray()));
        Assert.NotEqual(a, b);
    }

    [Fact]
    public void NonPe_Throws()
    {
        Assert.Throws<InvalidDataException>(() => PeImageHash.ComputeSha256(new byte[] { 0x4D, 0x5A, 0x00, 0x00 }));
        Assert.Throws<InvalidDataException>(() => PeImageHash.ComputeSha256(Encoding.ASCII.GetBytes("not a pe at all")));
    }

    /// <summary>Sanity: the hash of our synthetic PE differs from a plain SHA-256 of the file (which would include checksum/overlay).</summary>
    [Fact]
    public void PeHash_DiffersFromPlainFileHash()
    {
        var pe = BuildPe(overlay: new byte[] { 1, 2, 3, 4 });
        string plain = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(pe));
        Assert.NotEqual(plain, PeImageHash.ComputeSha256(pe));
    }
}
