using System.Security.Cryptography;
using BootSeal.Core;
using Xunit;

namespace BootSeal.Tests;

/// <summary>Managed-RSA stand-in for the TPM signer: same interface, software keys.</summary>
internal sealed class ManagedRsaSigner : IBaselineSigner
{
    public string ProviderName => "TestManagedRsa";
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly byte[] _publicBlob;

    public ManagedRsaSigner()
    {
        // Build a BCRYPT_RSAKEY_BLOB-shaped public blob: magic "RSA1", bitlen, cbPublicExp, cbModulus, cbPrime1, cbPrime2.
        var parameters = _rsa.ExportParameters(false);
        var blob = new List<byte>();
        blob.AddRange(BitConverter.GetBytes(0x31415352u));
        blob.AddRange(BitConverter.GetBytes((uint)(parameters.Modulus!.Length * 8)));
        blob.AddRange(BitConverter.GetBytes((uint)parameters.Exponent!.Length));
        blob.AddRange(BitConverter.GetBytes((uint)parameters.Modulus.Length));
        blob.AddRange(BitConverter.GetBytes(0u)); // cbPrime1
        blob.AddRange(BitConverter.GetBytes(0u)); // cbPrime2
        blob.AddRange(parameters.Exponent);
        blob.AddRange(parameters.Modulus);
        _publicBlob = [.. blob];
    }

    public string Fingerprint => BaselineSignature.FingerprintOf(_publicBlob);
    public byte[] ExportPublicKey() => _publicBlob;
    public byte[]? SignHash(byte[] hash) => _rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
}

public class JsonBaselineStoreTests : IDisposable
{
    private readonly string _dir;

    public JsonBaselineStoreTests()
    {
        // Under the test output dir: %TEMP% writes are denied in some locked-down shells.
        _dir = Path.Combine(AppContext.BaseDirectory, $"bootseal-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); }
        catch { /* best effort */ }
    }

    private static BaselineManifest Manifest(string reason) => new(
        1, DateTime.UtcNow, "test", reason, "boot1",
        new PcrBank(Enumerable.Range(0, 8).ToDictionary(i => i, i => "AA")),
        [new FileRecord("efi\\x.efi", 1, "BB")],
        null, null, null, null, null);

    [Fact]
    public void SaveAndLoad_RoundTrips()
    {
        var store = new JsonBaselineStore(_dir);
        var manifest = Manifest("initial");
        store.Save(manifest);

        var loaded = store.Load();
        Assert.NotNull(loaded);
        Assert.Equal("initial", loaded.Reason);
        Assert.Equal(loaded.EspFiles.Single().Path, "efi\\x.efi");
    }

    [Fact]
    public void Signature_RoundTrips_AndDetectsTampering()
    {
        var store = new JsonBaselineStore(_dir);
        var signer = new ManagedRsaSigner();
        store.Save(Manifest("signed"), signer);

        var integrity = store.ComputeIntegrity();
        Assert.True(integrity.SignaturePresent);
        Assert.True(integrity.SignatureValid);
        Assert.Equal(signer.Fingerprint, integrity.KeyFingerprint, ignoreCase: true);
        Assert.True(integrity.GenesisMatchesBaseline);

        // Rewrite the manifest behind the signer's back.
        var json = File.ReadAllText(Path.Combine(_dir, "baseline.json"));
        File.WriteAllText(Path.Combine(_dir, "baseline.json"), json.Replace("signed", "evil"));

        var tampered = store.ComputeIntegrity();
        Assert.True(tampered.SignaturePresent);
        Assert.False(tampered.SignatureValid);
        Assert.False(tampered.GenesisMatchesBaseline);
    }

    [Fact]
    public void UnsignedBaseline_ReportsAbsentSignature()
    {
        var store = new JsonBaselineStore(_dir);
        store.Save(Manifest("plain"));
        var integrity = store.ComputeIntegrity();
        Assert.False(integrity.SignaturePresent);
        Assert.Null(integrity.KeyFingerprint);
    }

    [Fact]
    public void History_AppendsAndDigestTracksBaseline()
    {
        var store = new JsonBaselineStore(_dir);
        store.Save(Manifest("v1"));
        var digest = store.CurrentBaselineDigest;

        store.AppendHistory(new Verdict(VerdictKind.Clean, Severity.Info, "all good", []), "boot1", digest);
        store.AppendHistory(new Verdict(VerdictKind.BaselineDrift, Severity.Warning, "drift", []), "boot2", digest);

        var history = store.ReadHistory(10);
        Assert.Equal(3, history.Count); // genesis + 2 verdicts
        Assert.Contains("BaselineCreated", history[0]);
        Assert.Contains("Clean", history[1]);
        Assert.Contains("BaselineDrift", history[2]);

        var (chainValid, breakIndex, _) = store.VerifyHistoryChain();
        Assert.True(chainValid);
        Assert.Null(breakIndex);

        // Baseline digest unchanged -> genesis anchor still matches.
        Assert.True(store.ComputeIntegrity().GenesisMatchesBaseline);
    }

    [Fact]
    public void ChainBreak_IsDetected()
    {
        var store = new JsonBaselineStore(_dir);
        store.Save(Manifest("v1"));
        store.AppendHistory(new Verdict(VerdictKind.Clean, Severity.Info, "ok", []), "boot1", store.CurrentBaselineDigest);
        store.AppendHistory(new Verdict(VerdictKind.Clean, Severity.Info, "ok2", []), "boot2", store.CurrentBaselineDigest);

        // An attacker (or careless cleanup) deletes the middle verdict entry.
        var path = Path.Combine(_dir, "history.jsonl");
        var lines = File.ReadAllLines(path);
        File.WriteAllLines(path, lines.Where((_, i) => i != 1));

        var (chainValid, breakIndex, _) = store.VerifyHistoryChain();
        Assert.False(chainValid);
        Assert.NotNull(breakIndex);
    }

    [Fact]
    public void BaselineRewrite_IsVisibleViaGenesisAnchor()
    {
        // The core "did anyone rewrite my baseline?" property: the genesis entry records the
        // creation-time digest; a silent rewrite changes the digest and contradicts the chain.
        var store = new JsonBaselineStore(_dir);
        store.Save(Manifest("v1"));
        var originalDigest = store.CurrentBaselineDigest;

        store.Save(Manifest("v2")); // rebased without a conscious --force flow

        Assert.NotEqual(originalDigest, store.CurrentBaselineDigest, StringComparer.OrdinalIgnoreCase);
        var integrity = store.ComputeIntegrity();
        Assert.False(integrity.GenesisMatchesBaseline);
    }

    [Fact]
    public void CorruptedBaseline_SurfacesInsteadOfThrowing()
    {
        var store = new JsonBaselineStore(_dir);
        File.WriteAllText(Path.Combine(_dir, "baseline.json"), "{ not json");
        var loaded = store.Load();
        Assert.Null(loaded);
        Assert.NotNull(store.LastError);
        Assert.Contains("could not be parsed", store.LastError);
    }
}
