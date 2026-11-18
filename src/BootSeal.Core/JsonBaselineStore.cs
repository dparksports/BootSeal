using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BootSeal.Core;

/// <summary>
/// File-backed baseline store: baseline.json under %ProgramData%\BootSeal, plus an
/// append-only history.jsonl that records every verify result together with the digest
/// of the baseline that was checked. The digest cross-check makes silent baseline
/// rewrites visible (a rewritten baseline contradicts the history trail); the digest
/// is also printed at creation so it can be recorded offline. Roadmap: sign the
/// baseline with a TPM-resident NCrypt key so rewrites fail verification outright.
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

    public string Location { get; }
    public string HistoryPath => Path.Combine(Path.GetDirectoryName(Location)!, "history.jsonl");
    public string? LastError { get; private set; }
    private readonly string? _initError;

    public JsonBaselineStore(string? directory = null)
    {
        var dir = directory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BootSeal");
        try
        {
            Directory.CreateDirectory(dir);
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

    public BaselineManifest? Load() => Load(out _, out _);

    public BaselineManifest? Load(out string currentDigest, out string lastRecordedDigest)
    {
        currentDigest = CurrentBaselineDigest;
        lastRecordedDigest = LastHistoryBaselineDigest();
        LastError = null;
        if (!File.Exists(Location)) return null;
        try
        {
            return JsonSerializer.Deserialize<BaselineManifest>(File.ReadAllText(Location), JsonOpts);
        }
        catch (Exception ex)
        {
            LastError = $"Baseline file at {Location} could not be parsed: {ex.Message}. " +
                        "It may have been tampered with or truncated - do NOT trust it; investigate, then rebase.";
            return null;
        }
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

    public void Save(BaselineManifest baseline)
    {
        ThrowIfUnwritable();
        var tmp = Location + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(baseline, JsonOpts));
        File.Move(tmp, Location, overwrite: true);
    }

    public void AppendHistory(Verdict verdict, string bootKey, string baselineDigest)
    {
        ThrowIfUnwritable();
        var entry = new HistoryEntry(DateTime.UtcNow, bootKey, verdict.Kind.ToString(), verdict.Severity.ToString(),
            verdict.Summary, baselineDigest);
        File.AppendAllText(HistoryPath, JsonSerializer.Serialize(entry, HistoryOpts) + Environment.NewLine);
    }

    private void ThrowIfUnwritable()
    {
        if (_initError is not null) throw new UnauthorizedAccessException(_initError);
    }

    public IReadOnlyList<string> ReadHistory(int last)
    {
        if (!File.Exists(HistoryPath)) return Array.Empty<string>();
        var lines = File.ReadAllLines(HistoryPath).Where(l => l.Length > 0).ToArray();
        return lines.TakeLast(Math.Max(0, last)).ToArray();
    }

    public sealed record HistoryEntry(
        [property: JsonPropertyName("utc")] DateTime Utc,
        [property: JsonPropertyName("bootKey")] string BootKey,
        [property: JsonPropertyName("kind")] string Kind,
        [property: JsonPropertyName("severity")] string Severity,
        [property: JsonPropertyName("summary")] string Summary,
        [property: JsonPropertyName("baselineDigest")] string BaselineDigest);

    private string LastHistoryBaselineDigest()
    {
        if (!File.Exists(HistoryPath)) return string.Empty;
        try
        {
            var lines = File.ReadAllLines(HistoryPath).Where(l => l.Length > 0).ToArray();
            if (lines.Length == 0) return string.Empty;
            var entry = JsonSerializer.Deserialize<HistoryEntry>(lines[^1], HistoryOpts);
            return entry?.BaselineDigest ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }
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
        IBitLockerProbe? bitLocker = null)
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

        return new EvidenceBundle(bootKey, capturedUtc, espFiles, espInspections, measured, pcrs,
            tpmAvailable, bcdAudit, winreAudit, gptLayout, uefiPolicy, guard, bitLockerCount, errors);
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
}
