using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BootSeal.Core;

/// <summary>
/// File-backed baseline store under %ProgramData%\BootSeal:
///   baseline.json - the manifest
///   baseline.sig  - PKCS#1 SHA-256 signature over the exact manifest bytes (TPM key when available)
///   baseline.pub  - exported public key; its SHA-256 is the offline-comparable fingerprint
///   history.jsonl - append-only, hash-chained verdict trail; the genesis entry anchors the
///                   creation-time baseline digest, so silent rewrites contradict the chain
///
/// Defense layers, honest about limits: the signature defeats non-TPM-aware tampering; the
/// printed fingerprint + digest defeat full-disk rewrites ONLY if the user compares offline
/// (`attest` command prints everything to anchor). A kernel attacker who calls the local TPM
/// and rebuilds the chain is detectable solely via that offline comparison.
/// </summary>
public sealed class JsonBaselineStore
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static readonly JsonSerializerOptions HistoryOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private const string GenesisMarker = "genesis";
    private const string GenesisKind = "BaselineCreated";

    public string Location { get; }
    public string StoreDirectory => Directory;
    public string SignaturePath => Path.Combine(Directory, "baseline.sig");
    public string PublicKeyPath => Path.Combine(Directory, "baseline.pub");
    public string HistoryPath => Path.Combine(Directory, "history.jsonl");
    public string? LastError { get; private set; }
    private readonly string? _initError;

    private string Directory => Path.GetDirectoryName(Location)!;

    public JsonBaselineStore(string? directory = null)
    {
        var dir = directory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BootSeal");
        try
        {
            System.IO.Directory.CreateDirectory(dir);
        }
        catch (Exception ex)
        {
            // Read-only commands (status/verify/report) must degrade gracefully when the
            // store directory cannot exist; only writes will fail, with this context.
            _initError = $"Cannot create the baseline directory '{dir}': {ex.Message}. " +
                         "Creating or updating a baseline needs elevation (or a writable location).";
        }
        Location = Path.Combine(dir, "baseline.json");
    }

    // ---------------------------------------------------------------- save / load

    public void Save(BaselineManifest baseline, IBaselineSigner? signer = null)
    {
        ThrowIfUnwritable();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(baseline, JsonOpts);
        File.WriteAllBytes(Location, bytes);

        if (signer is not null)
        {
            var signature = signer.SignHash(SHA256.HashData(bytes));
            if (signature is not null)
            {
                File.WriteAllBytes(SignaturePath, signature);
                File.WriteAllBytes(PublicKeyPath, signer.ExportPublicKey());
            }
            else
            {
                ClearSignature(); // signer present but refused (e.g. TPM busy) - fail visible, not stale
            }
        }
        else
        {
            ClearSignature();
        }

        // Genesis entry: anchors the creation-time digest and starts the hash chain.
        var digest = CurrentBaselineDigest;
        var fingerprint = KeyFingerprint;
        var summary = $"Baseline created ({baseline.CreatedByTool}, reason: {baseline.Reason})";
        var genesisEntry = new HistoryEntry(DateTime.UtcNow, baseline.BootKey, GenesisKind, "Info",
            summary, digest, fingerprint, GenesisMarker, null);
        AppendHistory(genesisEntry with { EntryHash = HashEntry(GenesisMarker, genesisEntry) });
    }

    public BaselineManifest? Load() => Load(out _);

    public BaselineManifest? Load(out BaselineIntegrity integrity)
    {
        integrity = ComputeIntegrity();
        LastError = null;
        if (!File.Exists(Location)) return null;
        try
        {
            return JsonSerializer.Deserialize<BaselineManifest>(File.ReadAllBytes(Location), JsonOpts);
        }
        catch (Exception ex)
        {
            LastError = $"Baseline file at {Location} could not be parsed: {ex.Message}. " +
                        "It may have been tampered with or truncated - do NOT trust it; investigate, then rebase.";
            return null;
        }
    }

    /// <summary>Integrity of whatever is currently stored (safe to call without a loadable manifest).</summary>
    public BaselineIntegrity ComputeIntegrity()
    {
        var digest = CurrentBaselineDigest;
        var fingerprint = KeyFingerprint;

        bool signaturePresent = File.Exists(SignaturePath) && File.Exists(PublicKeyPath);
        bool signatureValid = false;
        if (signaturePresent && File.Exists(Location))
        {
            var hash = SHA256.HashData(File.ReadAllBytes(Location));
            signatureValid = BaselineSignature.Verify(hash, File.ReadAllBytes(SignaturePath), File.ReadAllBytes(PublicKeyPath));
        }

        var (chainValid, breakIndex, _) = VerifyHistoryChain();
        bool genesisMatches = false;
        var genesis = ReadEntries().FirstOrDefault(e => e.Kind == GenesisKind);
        if (genesis is not null && digest.Length > 0)
            genesisMatches = string.Equals(genesis.BaselineDigest, digest, StringComparison.OrdinalIgnoreCase);

        return new BaselineIntegrity(signaturePresent, signatureValid, fingerprint, chainValid, breakIndex, genesisMatches);
    }

    /// <summary>SHA-256 of the stored baseline bytes; empty string when no baseline exists.</summary>
    public string CurrentBaselineDigest
    {
        get
        {
            if (!File.Exists(Location)) return string.Empty;
            try
            {
                return Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Location)));
            }
            catch
            {
                return string.Empty;
            }
        }
    }

    /// <summary>SHA-256 of the stored public key blob; null when the baseline is unsigned.</summary>
    public string? KeyFingerprint
    {
        get
        {
            if (!File.Exists(PublicKeyPath)) return null;
            try
            {
                return BaselineSignature.FingerprintOf(File.ReadAllBytes(PublicKeyPath));
            }
            catch
            {
                return null;
            }
        }
    }

    private void ClearSignature()
    {
        foreach (var path in new[] { SignaturePath, PublicKeyPath })
            if (File.Exists(path)) File.Delete(path);
    }

    // ---------------------------------------------------------------- history chain

    public void AppendHistory(Verdict verdict, string bootKey, string baselineDigest, string? keyFingerprint = null, bool genesis = false)
    {
        ThrowIfUnwritable();
        var prev = genesis ? GenesisMarker : (ReadEntries().LastOrDefault()?.EntryHash ?? GenesisMarker);
        var entry = new HistoryEntry(DateTime.UtcNow, bootKey, verdict.Kind.ToString(), verdict.Severity.ToString(),
            verdict.Summary, baselineDigest, keyFingerprint, prev, HashEntry(prev, verdict, bootKey, baselineDigest, keyFingerprint));
        File.AppendAllText(HistoryPath, JsonSerializer.Serialize(entry, HistoryOpts) + Environment.NewLine);
    }

    private void AppendHistory(HistoryEntry entry)
    {
        ThrowIfUnwritable();
        File.AppendAllText(HistoryPath, JsonSerializer.Serialize(entry, HistoryOpts) + Environment.NewLine);
    }

    /// <summary>Walks the chain; a break means entries were edited, deleted, or reordered.</summary>
    public (bool Valid, int? BreakIndex, string HeadHash) VerifyHistoryChain()
    {
        var entries = ReadEntries();
        string expectedPrev = GenesisMarker;
        string head = string.Empty;

        // Legacy entries written before chaining have EntryHash == null; they are skipped
        // from validation, and chaining starts fresh at the first entry that carries hashes.
        for (int i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            if (string.IsNullOrEmpty(e.EntryHash)) continue;

            var prev = string.IsNullOrEmpty(e.PrevHash) ? GenesisMarker : e.PrevHash;
            if (!string.Equals(prev, expectedPrev, StringComparison.OrdinalIgnoreCase))
                return (false, i, head);

            var recomputed = HashEntry(prev, e);
            if (!string.Equals(recomputed, e.EntryHash, StringComparison.OrdinalIgnoreCase))
                return (false, i, head);

            expectedPrev = e.EntryHash;
            head = e.EntryHash;
        }
        return (true, null, head);
    }

    /// <summary>The creation-time digest recorded by the genesis entry - the local anchor for `attest`.</summary>
    public string? CreationBaselineDigest() => ReadEntries().FirstOrDefault(e => e.Kind == GenesisKind)?.BaselineDigest;

    internal static string HashEntry(string prevHash, Verdict verdict, string bootKey, string baselineDigest, string? keyFingerprint) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"{prevHash}|{verdict.Kind}|{verdict.Severity}|{verdict.Summary}|{bootKey}|{baselineDigest}|{keyFingerprint ?? ""}")));

    private static string HashEntry(string prevHash, HistoryEntry e) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"{prevHash}|{e.Kind}|{e.Severity}|{e.Summary}|{e.BootKey}|{e.BaselineDigest}|{e.KeyFingerprint ?? ""}")));

    public IReadOnlyList<string> ReadHistory(int last)
    {
        if (!File.Exists(HistoryPath)) return Array.Empty<string>();
        var lines = File.ReadAllLines(HistoryPath).Where(l => l.Length > 0).ToArray();
        return lines.TakeLast(Math.Max(0, last)).ToArray();
    }

    private List<HistoryEntry> ReadEntries()
    {
        if (!File.Exists(HistoryPath)) return [];
        var entries = new List<HistoryEntry>();
        foreach (var line in File.ReadAllLines(HistoryPath))
        {
            if (line.Length == 0) continue;
            try
            {
                var e = JsonSerializer.Deserialize<HistoryEntry>(line, HistoryOpts);
                if (e is not null) entries.Add(e);
            }
            catch
            {
                // Unparseable line: it cannot participate in the chain, and its presence is
                // caught by VerifyHistoryChain when a later chained entry fails linkage.
            }
        }
        return entries;
    }

    private void ThrowIfUnwritable()
    {
        if (_initError is not null) throw new UnauthorizedAccessException(_initError);
    }

    public sealed record HistoryEntry(
        [property: JsonPropertyName("utc")] DateTime Utc,
        [property: JsonPropertyName("bootKey")] string BootKey,
        [property: JsonPropertyName("kind")] string Kind,
        [property: JsonPropertyName("severity")] string Severity,
        [property: JsonPropertyName("summary")] string Summary,
        [property: JsonPropertyName("baselineDigest")] string BaselineDigest,
        [property: JsonPropertyName("keyFingerprint")] string? KeyFingerprint,
        [property: JsonPropertyName("prevHash")] string? PrevHash,
        [property: JsonPropertyName("entryHash")] string? EntryHash);
}

/// <summary>Shared wiring that captures one full evidence bundle, converting per-source failures into ProbeErrors instead of aborting.</summary>
public static class EvidenceCapturer
{
    public static EvidenceBundle Capture(
        IBootAnchor anchor,
        ITpmEvidenceSource tpm,
        IEspDeepSource esp,
        IBcdSource? bcd = null,
        IWinReSource? winre = null,
        IGptSource? gpt = null,
        IUefiPolicySource? uefi = null,
        IDeviceGuardSource? deviceGuard = null,
        IBitLockerProbe? bitLocker = null,
        IServicingProbe? servicing = null,
        bool offlineContext = false)
    {
        var errors = new List<string>();

        var bootKey = SafeRef(() => anchor.CurrentBootKey(), errors, "boot anchor") ?? "unknown";
        var capturedUtc = DateTime.UtcNow;

        var pcrs = default(PcrBank);
        IReadOnlyList<TcgFileDigest> measured = Array.Empty<TcgFileDigest>();
        bool tpmAvailable = SafeBool(() => tpm.IsAvailable, errors, "TPM availability");
        if (tpmAvailable)
        {
            pcrs = SafeRef(() => tpm.ReadPcrs(), errors, "TPM PCR read");
            measured = SafeRef(() => tpm.ReadBootMeasuredFiles(), errors, "TCG event log") ?? Array.Empty<TcgFileDigest>();
        }

        var espResult = SafeRef(() => esp.Capture(), errors, "EFI System Partition");
        var espFiles = espResult?.Files ?? Array.Empty<FileRecord>();
        var espInspections = espResult?.Inspections ?? Array.Empty<EspFileInspection>();

        var bcdAudit = bcd is null ? null : SafeRef(() => bcd.Capture(), errors, "BCD store");
        var winreAudit = winre is null ? null : SafeRef(() => winre.Capture(), errors, "WinRE");
        var gptLayout = gpt is null ? null : SafeRef(() => gpt.Capture(), errors, "GPT layout");
        var uefiPolicy = uefi is null ? null : SafeRef(() => uefi.Capture(), errors, "UEFI Secure Boot variables");
        var guard = deviceGuard is null ? null : SafeRef(() => deviceGuard.Capture(), errors, "Device Guard (VBS)");
        var bitLockerCount = bitLocker is null ? 0 : SafeInt(() => bitLocker.CountEventsSinceBoot(), errors, "BitLocker event log");
        var recentUpdates = servicing is null
            ? Array.Empty<string>()
            : SafeRef(() => servicing.RecentKbIds(14), errors, "Windows Update history") ?? Array.Empty<string>();
        var ubr = servicing is null ? null : SafeNullableInt(() => servicing.CurrentUbr(), errors, "servicing level (UBR)");

        return new EvidenceBundle(bootKey, capturedUtc, espFiles, espInspections, measured, pcrs,
            tpmAvailable, bcdAudit, winreAudit, gptLayout, uefiPolicy, guard, bitLockerCount, errors,
            recentUpdates, ubr, offlineContext);
    }

    private static T? SafeRef<T>(Func<T> action, List<string> errors, string area) where T : class
    {
        try
        {
            return action();
        }
        catch (Exception ex)
        {
            errors.Add($"{area}: {ex.Message}");
            return null;
        }
    }

    private static bool SafeBool(Func<bool> action, List<string> errors, string area)
    {
        try
        {
            return action();
        }
        catch (Exception ex)
        {
            errors.Add($"{area}: {ex.Message}");
            return false;
        }
    }

    private static int SafeInt(Func<int> action, List<string> errors, string area)
    {
        try
        {
            return action();
        }
        catch (Exception ex)
        {
            errors.Add($"{area}: {ex.Message}");
            return 0;
        }
    }

    private static int? SafeNullableInt(Func<int?> action, List<string> errors, string area)
    {
        try
        {
            return action();
        }
        catch (Exception ex)
        {
            errors.Add($"{area}: {ex.Message}");
            return null;
        }
    }
}
