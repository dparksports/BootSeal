using System.Security.Cryptography;
using System.Text;
using BootSeal.Core;
using Xunit;

namespace BootSeal.Tests;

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

        var loaded = store.Load(out var digest, out var recorded);
        Assert.NotNull(loaded);
        Assert.Equal("initial", loaded.Reason);
        Assert.Equal(loaded.EspFiles.Single().Path, "efi\\x.efi");
        Assert.NotEmpty(digest);
        Assert.Empty(recorded); // no history yet
    }

    [Fact]
    public void History_AppendsAndDigestTracksBaseline()
    {
        var store = new JsonBaselineStore(_dir);
        var manifest = Manifest("v1");
        store.Save(manifest);
        var digest = store.CurrentBaselineDigest;

        store.AppendHistory(new Verdict(VerdictKind.Clean, Severity.Info, "all good", []), "boot1", digest);
        store.AppendHistory(new Verdict(VerdictKind.BaselineDrift, Severity.Warning, "drift", []), "boot2", digest);

        var history = store.ReadHistory(10);
        Assert.Equal(2, history.Count);
        Assert.Contains("Clean", history[0]);
        Assert.Contains("BaselineDrift", history[1]);

        // Baseline digest unchanged -> last recorded digest matches current digest.
        store.Load(out var currentDigest, out var lastRecorded);
        Assert.Equal(currentDigest, lastRecorded, ignoreCase: true);
    }

    [Fact]
    public void BaselineRewrite_IsVisibleAsDigestMismatch()
    {
        // The core "did anyone rewrite my baseline?" property: history records the digest
        // it checked; a silent rewrite changes the digest and contradicts the trail.
        var store = new JsonBaselineStore(_dir);
        store.Save(Manifest("v1"));
        var originalDigest = store.CurrentBaselineDigest;
        store.AppendHistory(new Verdict(VerdictKind.Clean, Severity.Info, "ok", []), "boot1", originalDigest);

        store.Save(Manifest("v2")); // tampered/rebased without history check

        store.Load(out var currentDigest, out var lastRecorded);
        Assert.NotEqual(originalDigest, currentDigest, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(originalDigest, lastRecorded, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void CorruptedBaseline_SurfacesInsteadOfThrowing()
    {
        var store = new JsonBaselineStore(_dir);
        File.WriteAllText(Path.Combine(_dir, "baseline.json"), "{ not json");
        var loaded = store.Load(out _, out _);
        Assert.Null(loaded);
        Assert.NotNull(store.LastError);
        Assert.Contains("could not be parsed", store.LastError);
    }
}
