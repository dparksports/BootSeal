using System.Text;
using BootSeal.Core;
using Xunit;

namespace BootSeal.Tests;

public class PeImageHashTests
{
    [Fact]
    public void Hash_IsDeterministic()
    {
        var a = PeImageHash.ComputeSha256(TestPeBuilder.Build());
        var b = PeImageHash.ComputeSha256(TestPeBuilder.Build());
        Assert.Equal(a, b);
    }

    [Fact]
    public void CheckSumField_DoesNotAffectHash()
    {
        var a = PeImageHash.ComputeSha256(TestPeBuilder.Build(checksum: 0x1234));
        var b = PeImageHash.ComputeSha256(TestPeBuilder.Build(checksum: 0xBEEF));
        Assert.Equal(a, b);
    }

    [Fact]
    public void CertificateOverlay_DoesNotAffectHash()
    {
        var a = PeImageHash.ComputeSha256(TestPeBuilder.Build());
        var b = PeImageHash.ComputeSha256(TestPeBuilder.Build(overlay: Encoding.ASCII.GetBytes("this would be a signature blob")));
        Assert.Equal(a, b);
    }

    [Fact]
    public void SectionContentChange_ChangesHash()
    {
        var a = PeImageHash.ComputeSha256(TestPeBuilder.Build());
        var b = PeImageHash.ComputeSha256(TestPeBuilder.Build(section: Enumerable.Repeat((byte)0xAB, 0x100).ToArray()));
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
        var pe = TestPeBuilder.Build(overlay: new byte[] { 1, 2, 3, 4 });
        string plain = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(pe));
        Assert.NotEqual(plain, PeImageHash.ComputeSha256(pe));
    }
}
