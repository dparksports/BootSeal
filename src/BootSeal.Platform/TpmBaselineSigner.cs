using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BootSeal.Core;

namespace BootSeal.Platform;

/// <summary>
/// Baseline signing with a TPM-resident RSA key from the Microsoft Platform Crypto
/// Provider. The private key never leaves the TPM; the public half is exported as a
/// BCRYPT_RSAKEY_BLOB for software verification (BaselineSignature) and offline
/// fingerprinting. Producing a fresh signature requires calling THIS machine's TPM -
/// that is the tamper-evidence boundary, and `attest` is its offline anchor.
/// </summary>
public sealed class TpmBaselineSigner : IBaselineSigner
{
    public string ProviderName => "Microsoft Platform Crypto Provider";
    public string Fingerprint => BaselineSignature.FingerprintOf(ExportPublicKey());

    /// <summary>Opens the provider and key, creating (and finalizing) the key on first use.</summary>
    public static TpmBaselineSigner? TryCreate()
    {
        try
        {
            var signer = new TpmBaselineSigner();
            signer.ExportPublicKey(); // forces provider open + key creation
            return signer;
        }
        catch
        {
            return null; // no TPM / no platform provider / key refused - caller falls back to unsigned
        }
    }

    public byte[] ExportPublicKey() => WithKey(key => key.ExportPublicKeyBlob());

    public byte[]? SignHash(byte[] hash) => WithKey(key => key.SignHash(hash));

    private TResult WithKey<TResult>(Func<NCryptKey, TResult> action)
    {
        var key = NCryptKey.OpenOrCreate();
        try
        {
            return action(key);
        }
        finally
        {
            key.Dispose();
        }
    }
}

/// <summary>NCrypt key handle wrapping: open, or create 2048-bit RSA + finalize on first use.</summary>
internal sealed class NCryptKey : IDisposable
{
    private IntPtr _provider;
    private IntPtr _key;

    public static NCryptKey OpenOrCreate()
    {
        var key = new NCryptKey();
        if (Native.NCryptOpenStorageProvider(out key._provider, "Microsoft Platform Crypto Provider", 0) != 0)
            throw new Win32Exception("Platform Crypto Provider could not be opened - no TPM?");

        if (Native.NCryptOpenKey(key._provider, out key._key, "BootSealBaseline_v1", 0, 0) != 0)
        {
            if (Native.NCryptCreatePersistedKey(key._provider, out key._key, "RSA", "BootSealBaseline_v1", 0, NcryptOverwriteKeyFlag) != 0)
                throw new Win32Exception("TPM key creation failed.");

            // Length must be set before finalize; NCrypt wants it as a 4-byte LE DWORD.
            var length = BitConverter.GetBytes(2048);
            if (Native.NCryptSetProperty(key._key, "Length", length, length.Length, 0) != 0)
                throw new Win32Exception("TPM key length property failed.");
            if (Native.NCryptFinalizeKey(key._key, 0) != 0)
                throw new Win32Exception("TPM key finalize failed.");
        }
        return key;
    }

    public byte[] ExportPublicKeyBlob()
    {
        int size = 0;
        var status = Native.NCryptExportKey(_key, IntPtr.Zero, "PUBLICKEYBLOB", IntPtr.Zero, null, 0, out size, 0);
        if (status != 0) throw new Win32Exception(status, "Public key export (size) failed.");

        var blob = new byte[size];
        status = Native.NCryptExportKey(_key, IntPtr.Zero, "PUBLICKEYBLOB", IntPtr.Zero, blob, blob.Length, out size, 0);
        if (status != 0) throw new Win32Exception(status, "Public key export failed.");
        return blob[..size];
    }

    public byte[]? SignHash(byte[] hash)
    {
        var paddingInfo = new Native.BcryptPkcs1PaddingInfo { AlgId = "SHA256" };
        var signature = new byte[256];
        var status = Native.NCryptSignHash(_key, ref paddingInfo, hash, hash.Length,
            signature, signature.Length, out var written, NcryptPadPkcs1Flag);
        if (status != 0) throw new Win32Exception(status, "TPM hash signing failed.");
        return signature[..written];
    }

    public void Dispose()
    {
        if (_key != IntPtr.Zero) Native.NCryptFreeObject(_key);
        if (_provider != IntPtr.Zero) Native.NCryptFreeObject(_provider);
        _key = _provider = IntPtr.Zero;
    }

    private const int NcryptOverwriteKeyFlag = 0x1;
    private const int NcryptPadPkcs1Flag = 0x2;

    internal static class Native
    {
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        public static extern int NCryptOpenStorageProvider(out IntPtr phProv, string pszProviderName, int dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        public static extern int NCryptOpenKey(IntPtr hProv, out IntPtr phKey, string pszKeyName, int dwLegacyKeySpec, int dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        public static extern int NCryptCreatePersistedKey(IntPtr hProv, out IntPtr phKey, string pszAlgId, string pszKeyName, int dwLegacyKeySpec, int dwFlags);

        [DllImport("ncrypt.dll")]
        public static extern int NCryptFinalizeKey(IntPtr hKey, int dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        public static extern int NCryptSetProperty(IntPtr hObject, string pszProperty, byte[] pbInput, int cbInput, int dwFlags);

        [DllImport("ncrypt.dll")]
        public static extern int NCryptSignHash(IntPtr hKey, ref BcryptPkcs1PaddingInfo pPaddingInfo,
            byte[] pbHash, int cbHash, byte[] pbSignature, int cbSignature, out int pcbResult, int dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        public static extern int NCryptExportKey(IntPtr hKey, IntPtr hImportKey, string pszBlobType,
            IntPtr pParameterList, byte[]? pbOutput, int cbOutput, out int pcbResult, int dwFlags);

        [DllImport("ncrypt.dll")]
        public static extern int NCryptFreeObject(IntPtr hObject);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct BcryptPkcs1PaddingInfo
        {
            [MarshalAs(UnmanagedType.LPWStr)]
            public string AlgId;
        }
    }
}
