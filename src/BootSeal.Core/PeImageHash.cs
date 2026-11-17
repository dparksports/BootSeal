using System.Security.Cryptography;

namespace BootSeal.Core;

/// <summary>
/// Computes the Authenticode-style SHA-256 "PE image hash" of a Portable Executable:
/// the image headers + section table with the CheckSum field and the Certificate
/// (Security) directory entry zeroed, followed by each section's raw data. Anything
/// appended after the sections (i.e. the Authenticode signature blob itself) is not
/// hashed - so the hash of a signed file equals the hash of the same file unsigned.
/// This replaces shelling out to Sysinternals sigcheck at runtime.
/// </summary>
public static class PeImageHash
{
    public static string ComputeSha256(byte[] pe)
    {
        if (pe.Length < 0x40 || pe[0] != 'M' || pe[1] != 'Z')
            throw new InvalidDataException("Not a PE image (missing MZ header).");
        int eLfanew = BitConverter.ToInt32(pe, 0x3C);
        if (eLfanew + 24 > pe.Length || pe[eLfanew] != 'P' || pe[eLfanew + 1] != 'E' || pe[eLfanew + 2] != 0 || pe[eLfanew + 3] != 0)
            throw new InvalidDataException("Not a PE image (missing PE signature).");

        int coff = eLfanew + 4;
        ushort numberOfSections = BitConverter.ToUInt16(pe, coff + 2);
        ushort sizeOfOptionalHeader = BitConverter.ToUInt16(pe, coff + 16);
        int optional = coff + 20;
        int sectionTable = optional + sizeOfOptionalHeader;
        if (sectionTable + numberOfSections * 40 > pe.Length)
            throw new InvalidDataException("Section table extends past end of file.");

        // Optional header layout differences between PE32 and PE32+.
        ushort magic = BitConverter.ToUInt16(pe, optional);
        int checksumOffset;
        int certificateDirOffset;
        switch (magic)
        {
            case 0x10B: // PE32
                checksumOffset = optional + 64;
                certificateDirOffset = optional + 96 + 4 * 8; // data directories start at +96, index 4
                break;
            case 0x20B: // PE32+
                checksumOffset = optional + 64;
                certificateDirOffset = optional + 112 + 4 * 8; // data directories start at +112, index 4
                break;
            default:
                throw new InvalidDataException($"Unknown optional header magic 0x{magic:X4}.");
        }

        using var sha = SHA256.Create();
        var stream = new HashStream(sha, pe, checksumOffset, certificateDirOffset);

        // 1) Everything up to the end of the section table (headers region).
        stream.Append(0, sectionTable + numberOfSections * 40);

        // 2) Each section's raw data, ordered by raw offset (the order affects the hash).
        var sections = new List<(int Pointer, int Size)>();
        for (int i = 0; i < numberOfSections; i++)
        {
            int s = sectionTable + i * 40;
            int pointer = (int)BitConverter.ToUInt32(pe, s + 20);
            int rawSize = (int)BitConverter.ToUInt32(pe, s + 16);
            if (pointer > 0 && rawSize > 0) sections.Add((pointer, Math.Min(rawSize, pe.Length - pointer)));
        }
        foreach (var (pointer, size) in sections.OrderBy(s => s.Pointer))
            stream.Append(pointer, size);

        sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return Convert.ToHexString(sha.Hash ?? throw new InvalidOperationException("Hash computation failed."));
    }

    public static string ComputeSha256(string path)
    {
        var bytes = File.ReadAllBytes(path);
        return ComputeSha256(bytes);
    }

    /// <summary>Byte stream that returns zeroed bytes for the CheckSum field and the Security directory entry.</summary>
    private sealed class HashStream(SHA256 sha, byte[] pe, int checksumOffset, int certDirOffset)
    {
        public void Append(int start, int count)
        {
            int end = start + count;
            for (int i = start; i < end; )
            {
                int run = end - i;
                bool inChecksum = i < checksumOffset + 4 && i + run > checksumOffset;
                bool inCertDir = i < certDirOffset + 8 && i + run > certDirOffset;
                if (inChecksum || inCertDir)
                {
                    // Emit the region byte-by-byte, substituting zeros inside protected fields.
                    for (int j = i; j < i + run; j++)
                    {
                        bool zero = (j >= checksumOffset && j < checksumOffset + 4) ||
                                    (j >= certDirOffset && j < certDirOffset + 8);
                        byte b = zero ? (byte)0 : pe[j];
                        sha.TransformBlock([b], 0, 1, null, 0);
                    }
                    i += run;
                }
                else
                {
                    sha.TransformBlock(pe, i, run, null, 0);
                    i += run;
                }
            }
        }
    }
}
