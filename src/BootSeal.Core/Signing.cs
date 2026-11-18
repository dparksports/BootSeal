using System.Security.Cryptography;

namespace BootSeal.Core;

/// <summary>
/// Signs the baseline manifest. The production implementation (Platform.TpmBaselineSigner)
/// uses a TPM-resident key from the Microsoft Platform Crypto Provider: producing a valid
/// signature requires that machine's TPM, so file-level baseline rewrites by non-TPM-aware
/// software fail verification. Tests use a managed-RSA implementation.
/// A kernel-level attacker can call the local TPM too - that residual is what the offline
/// attestation (`attest` command, printed digest + key fingerprint) is for.
/// </summary>
public interface IBaselineSigner
{
    /// <summary>SHA-256 of the exported public key blob - the offline-comparable fingerprint.</summary>
    string Fingerprint { get; }

    /// <summary>Exported public key (BCRYPT_RSAKEY_BLOB format) written alongside baseline.sig.</summary>
    byte[] ExportPublicKey();

    /// <summary>PKCS#1 v1.5 SHA-256 signature over the hash; null when the key cannot be used.</summary>
    byte[]? SignHash(byte[] hash);

    string ProviderName { get; }
}

/// <summary>
/// Software verification of a TPM-produced baseline signature: parses the exported
/// BCRYPT_RSAKEY_BLOB into RSAParameters and checks the PKCS#1 v1.5 SHA-256 signature.
/// Verification never touches the TPM - the signature is checked against the stored
/// public key, which the offline fingerprint anchors.
/// </summary>
public static class BaselineSignature
{
    private const uint BcryptRsaKeyBlobMagic = 0x31415352; // "RSA1"

    public static bool Verify(byte[] hash, byte[] signature, byte[] publicKeyBlob)
    {
        try
        {
            var (exponent, modulus) = ParsePublicKeyBlob(publicKeyBlob);
            using var rsa = RSA.Create(new RSAParameters { Exponent = exponent, Modulus = modulus });
            return rsa.VerifyHash(hash, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>BCRYPT_RSAKEY_BLOB: magic(4) bitlen(4) cbPublicExp(4) cbModulus(4) cbPrime1(4) cbPrime2(4), then exponent + modulus.</summary>
    public static (byte[] Exponent, byte[] Modulus) ParsePublicKeyBlob(byte[] blob)
    {
        if (blob.Length < 24 || BitConverter.ToUInt32(blob, 0) != BcryptRsaKeyBlobMagic)
            throw new InvalidDataException("Public key blob is not a BCRYPT_RSAKEY_BLOB.");
        int cbPublicExp = BitConverter.ToInt32(blob, 8);
        int cbModulus = BitConverter.ToInt32(blob, 12);
        int offset = 24;
        if (offset + cbPublicExp + cbModulus > blob.Length)
            throw new InvalidDataException("Truncated public key blob.");
        var exponent = blob[offset..(offset + cbPublicExp)];
        var modulus = blob[(offset + cbPublicExp)..(offset + cbPublicExp + cbModulus)];
        return (exponent, modulus);
    }

    public static string FingerprintOf(byte[] publicKeyBlob) =>
        Convert.ToHexString(SHA256.HashData(publicKeyBlob));
}
