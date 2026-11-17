using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BootSeal.Core;
using Xunit;

namespace BootSeal.Tests;

public class EfiSignatureListTests
{
    private static readonly Guid Sha256Type = EfiSignatureList.CertSha256Guid;
    private static readonly Guid X509Type = EfiSignatureList.CertX509Guid;

    private static byte[] HashList(params byte[][] hashes)
    {
        int signatureSize = 16 + 32;
        int listSize = 28 + signatureSize * hashes.Length;
        var blob = new List<byte>();
        blob.AddRange(Sha256Type.ToByteArray());
        blob.AddRange(BitConverter.GetBytes(listSize));
        blob.AddRange(BitConverter.GetBytes(0)); // headerSize
        blob.AddRange(BitConverter.GetBytes(signatureSize));
        foreach (var hash in hashes)
        {
            Assert.Equal(32, hash.Length);
            blob.AddRange(new Guid().ToByteArray()); // owner GUID (zeros)
            blob.AddRange(hash);
        }
        return blob.ToArray();
    }

    private static byte[] CertList(byte[] der)
    {
        int signatureSize = 16 + der.Length;
        int listSize = 28 + signatureSize;
        var blob = new List<byte>();
        blob.AddRange(X509Type.ToByteArray());
        blob.AddRange(BitConverter.GetBytes(listSize));
        blob.AddRange(BitConverter.GetBytes(0));
        blob.AddRange(BitConverter.GetBytes(signatureSize));
        blob.AddRange(new Guid().ToByteArray());
        blob.AddRange(der);
        return blob.ToArray();
    }

    [Fact]
    public void ParsesDbxHashEntries()
    {
        byte[] h1 = SHA256.HashData("revoked-image-1"u8.ToArray());
        byte[] h2 = SHA256.HashData("revoked-image-2"u8.ToArray());
        var parsed = EfiSignatureList.Parse(HashList(h1, h2));

        Assert.Equal(2, parsed.TotalSignatures);
        Assert.Equal(2, parsed.Sha256Hashes.Count);
        Assert.Equal(Convert.ToHexString(h1), parsed.Sha256Hashes[0]);
        Assert.Equal(Convert.ToHexString(h2), parsed.Sha256Hashes[1]);
    }

    [Fact]
    public void ContainsHash_MatchesCaseInsensitive()
    {
        byte[] h = SHA256.HashData("x"u8.ToArray());
        var parsed = EfiSignatureList.Parse(HashList(h));
        Assert.True(EfiSignatureList.ContainsHash(parsed, Convert.ToHexString(h).ToLowerInvariant()));
        Assert.False(EfiSignatureList.ContainsHash(parsed, "4594588E40707C2A7156372D627C28266922332617300C7E283226343202652A"));
    }

    [Fact]
    public void ParsesX509Certificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=BootSealTest", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        byte[] der = cert.Export(X509ContentType.Cert);

        var parsed = EfiSignatureList.Parse(CertList(der));

        Assert.Equal(1, parsed.TotalSignatures);
        var entry = Assert.Single(parsed.Certificates);
        Assert.Equal(cert.Thumbprint, entry.Thumbprint);
        Assert.Contains("BootSealTest", entry.Subject);
    }

    [Fact]
    public void TruncatedList_ProducesWarningNotThrow()
    {
        var full = HashList(SHA256.HashData("x"u8.ToArray()));
        var truncated = full[..(full.Length - 10)]; // cut inside a signature
        var parsed = EfiSignatureList.Parse(truncated);
        Assert.NotEmpty(parsed.Warnings);
    }

    [Fact]
    public void BlackLotusHashConstant_IsPresentInDbxWhenRevoked()
    {
        byte[] blackLotus = Convert.FromHexString(EfiSignatureList.BlackLotusVulnerableBootmgrSha256);
        var parsed = EfiSignatureList.Parse(HashList(blackLotus));
        Assert.True(EfiSignatureList.ContainsHash(parsed, EfiSignatureList.BlackLotusVulnerableBootmgrSha256));
    }
}
