using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace BootSeal.Core;

/// <summary>
/// Parser for EFI_SIGNATURE_LIST blobs - the wire format of the UEFI Secure Boot
/// databases db/dbx/KEK/PK (and DBXUpdate.bin). Handles SHA-256 hash entries and
/// X.509 certificate entries, tolerating malformed entries without failing the rest.
/// </summary>
public static class EfiSignatureList
{
    public static readonly Guid CertSha256Guid = new("c1c41626-504c-4092-aca9-41f936934328");
    public static readonly Guid CertX509Guid = new("a5c059a1-94e4-4138-87ab-5a5cd152628f");
    public static readonly Guid CertX509GuidAlt = new("a5c059a1-94e4-4aa7-87b5-ab155c2bf072");

    public sealed record CertInfo(string Subject, string Issuer, string Thumbprint);

    public sealed record ParseResult(
        int TotalSignatures,
        IReadOnlyList<string> Sha256Hashes,   // uppercase hex, as found in dbx
        IReadOnlyList<CertInfo> Certificates,
        IReadOnlyList<string> Warnings);

    public static ParseResult Parse(byte[] data)
    {
        var hashes = new List<string>();
        var certs = new List<CertInfo>();
        var warnings = new List<string>();
        int signatures = 0;
        int offset = 0;

        // EFI_SIGNATURE_LIST: SignatureType GUID(16) SignatureListSize(4) SignatureHeaderSize(4) SignatureSize(4)
        while (offset + 28 <= data.Length)
        {
            var typeGuid = new Guid(data.AsSpan(offset, 16));
            int listSize = BitConverter.ToInt32(data, offset + 16);
            int headerSize = BitConverter.ToInt32(data, offset + 20);
            int signatureSize = BitConverter.ToInt32(data, offset + 24);

            // Bounds: must make forward progress and stay inside the buffer.
            if (listSize < 28 || offset + listSize > data.Length)
            {
                warnings.Add($"Truncated signature list at offset {offset} (listSize={listSize}).");
                break;
            }
            if (signatureSize <= 16 || signatureSize > listSize)
            {
                warnings.Add($"Unusable SignatureSize={signatureSize} at offset {offset}; skipping list.");
                offset += listSize;
                continue;
            }

            int sigsStart = offset + 28 + headerSize;
            int listEnd = offset + listSize;
            for (int sig = sigsStart; sig + signatureSize <= listEnd; sig += signatureSize)
            {
                // EFI_SIGNATURE_DATA: Owner GUID(16) + payload
                int payloadStart = sig + 16;
                int payloadLength = signatureSize - 16;
                signatures++;

                if (typeGuid == CertSha256Guid && payloadLength == 32)
                {
                    hashes.Add(Convert.ToHexString(data, payloadStart, payloadLength));
                }
                else if (typeGuid == CertX509Guid || typeGuid == CertX509GuidAlt)
                {
                    try
                    {
                        var cert = X509CertificateLoader.LoadCertificate(data.AsSpan(payloadStart, payloadLength).ToArray());
                        certs.Add(new CertInfo(cert.Subject, cert.Issuer, cert.Thumbprint));
                    }
                    catch (Exception ex)
                    {
                        warnings.Add($"Certificate at offset {payloadStart} did not parse: {ex.Message}");
                    }
                }
                // Other GUIDs (PKCS7 etc.): counted but not interpreted.
            }
            offset = listEnd;
        }

        return new ParseResult(signatures, hashes, certs, warnings);
    }

    /// <summary>The Baton Drop / BlackLotus vulnerable bootmgr hash (KB5025885 revocation target).</summary>
    public const string BlackLotusVulnerableBootmgrSha256 =
        "4594588E40707C2A7156372D627C28266922332617300C7E283226343202652A";

    public static bool ContainsHash(ParseResult parsed, string sha256Hex) =>
        parsed.Sha256Hashes.Any(h => string.Equals(h, sha256Hex, StringComparison.OrdinalIgnoreCase));
}
