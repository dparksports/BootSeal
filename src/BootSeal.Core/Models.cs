namespace BootSeal.Core;

/// <summary>A single file captured from the EFI System Partition.</summary>
/// <param name="Path">Volume-relative, lowercase, backslash-separated (e.g. "efi\microsoft\boot\bootmgfw.efi").</param>
public sealed record FileRecord(string Path, long Size, string Sha256);

/// <summary>TPM Platform Configuration Registers keyed by index ("0".."7"), hex-encoded SHA-256 digests.</summary>
public sealed record PcrBank(IReadOnlyDictionary<int, string> Values)
{
    public static bool Equals(PcrBank? a, PcrBank? b)
    {
        if (a is null || b is null) return ReferenceEquals(a, b);
        if (a.Values.Count != b.Values.Count) return false;
        foreach (var (index, value) in a.Values)
            if (!b.Values.TryGetValue(index, out var other) ||
                !string.Equals(value, other, StringComparison.OrdinalIgnoreCase))
                return false;
        return true;
    }

    /// <summary>Indices where the two banks disagree, ascending.</summary>
    public static IReadOnlyList<int> Diff(PcrBank a, PcrBank b)
    {
        var drift = new List<int>();
        foreach (var index in a.Values.Keys.Union(b.Values.Keys).Order())
        {
            a.Values.TryGetValue(index, out var va);
            b.Values.TryGetValue(index, out var vb);
            if (!string.Equals(va, vb, StringComparison.OrdinalIgnoreCase)) drift.Add(index);
        }
        return drift;
    }
}

/// <summary>A file measured by the boot chain into the TPM at boot time, recovered from the TCG event log.</summary>
/// <param name="Path">Best-effort file hint from the UEFI device path, normalized like <see cref="FileRecord.Path"/>.</param>
public sealed record TcgFileDigest(string Path, string Sha256, int PcrIndex, uint EventType);

public sealed record BcdAudit(string RawStoreSha256, IReadOnlyDictionary<string, string> Entries);

public sealed record WinReAudit(
    string Status,           // "Enabled" / "Disabled" / "Unknown"
    string? ImagePath,       // where winre.wim lives, as reagentc reports it
    string? ImageSha256,
    long? ImageSize,
    string? ReAgentXmlSha256);

public sealed record GptPartition(int Index, ulong FirstLba, ulong LastLba, string TypeGuid, string Name);

/// <param name="SectorSize">Defaults to 512 so baselines captured before the field existed still deserialize.</param>
public sealed record GptLayout(string LayoutSha256, IReadOnlyList<GptPartition> Partitions, int SectorSize = 512);

public sealed record UefiPolicyState(
    bool? SecureBoot,
    bool? SetupMode,
    IReadOnlyList<string> DbCertThumbprints,
    int DbxCount,
    string DbxBlobSha256,
    string DbBlobSha256);

public sealed record DeviceGuardState(
    int VbsStatus, // 0 off, 1 configured not running, 2 running
    IReadOnlyList<string> RunningServices);

/// <summary>Everything captured in one verify/baseline pass. Sources may be null when their probe failed or is unavailable; capture errors are collected rather than swallowed.</summary>
public sealed record EvidenceBundle(
    string BootKey,
    DateTime CapturedUtc,
    IReadOnlyList<FileRecord> EspFiles,
    IReadOnlyList<EspFileInspection> EspInspections,
    IReadOnlyList<TcgFileDigest> BootMeasuredFiles,
    PcrBank? Pcrs,
    bool TpmAvailable,
    BcdAudit? Bcd,
    WinReAudit? WinRe,
    GptLayout? Gpt,
    UefiPolicyState? Uefi,
    DeviceGuardState? DeviceGuard,
    int BitLockerEventCountSinceBoot,
    IReadOnlyList<string> ProbeErrors,
    IReadOnlyList<string> RecentUpdates = null!,   // KB ids installed in the correlation window
    int? Ubr = null,                               // current servicing level; null when unreadable
    bool OfflineContext = false);                  // WinPE / --offline external verification

/// <summary>The trusted reference created by an explicit `baseline` run.</summary>
/// <param name="SigningKeyFingerprint">SHA-256 of the signing key's public blob, recorded inside the signed manifest itself.</param>
/// <param name="Ubr">Windows servicing level (Update Build Revision) at baseline time; 0 = unknown.</param>
public sealed record BaselineManifest(
    int SchemaVersion,
    DateTime CreatedUtc,
    string CreatedByTool,
    string Reason,
    string BootKey,
    PcrBank Pcrs,
    IReadOnlyList<FileRecord> EspFiles,
    BcdAudit? Bcd,
    WinReAudit? WinRe,
    GptLayout? Gpt,
    UefiPolicyState? Uefi,
    DeviceGuardState? DeviceGuard,
    string? SigningKeyFingerprint = null,
    int Ubr = 0);

/// <summary>Integrity state of the stored baseline + history trail, computed on every load.</summary>
public sealed record BaselineIntegrity(
    bool SignaturePresent,          // baseline.sig + baseline.pub exist
    bool SignatureValid,            // manifest bytes verify against the stored public key
    string? KeyFingerprint,         // SHA-256 of the public key blob (null when unsigned)
    bool ChainValid,                // history.jsonl hash chain is intact
    int? ChainBreakIndex,           // first broken entry, when ChainValid is false
    bool GenesisMatchesBaseline);   // creation-time digest still matches the stored bytes

public enum VerdictKind
{
    /// <summary>No baseline exists yet - run `BootSeal baseline` to create one.</summary>
    BaselineMissing,
    /// <summary>All comparisons pass.</summary>
    Clean,
    /// <summary>ESP files differ from their boot-time measurements - something wrote to the boot chain after this machine booted.</summary>
    TamperedSinceBoot,
    /// <summary>The chain that executed at boot differs from baseline. Update-shaped drift is distinguished from unexplained drift by severity.</summary>
    BootChainChanged,
    /// <summary>PCRs changed but on-disk files did not - firmware, option ROM, or hardware config changed, or an implant measured differently.</summary>
    FirmwareChanged,
    /// <summary>On-disk state drifted from baseline without a corresponding boot-chain change - a payload was stored, not executed.</summary>
    BaselineDrift,
    /// <summary>Secure Boot policy changed (db/dbx). Legitimate via Windows updates; verify before rebasing.</summary>
    PolicyChanged,
    /// <summary>Secure Boot turned off or firmware entered Setup Mode - red alert.</summary>
    PolicyRegression,
    /// <summary>Baseline-free anomaly pattern detected (partition geometry, PE structure, lookalike names, ...).</summary>
    AnomalyDetected,
    /// <summary>The stored baseline or its history trail was rewritten outside a conscious rebase.</summary>
    BaselineTampered,
    /// <summary>TPM evidence unavailable, so the boot-time comparisons could not run.</summary>
    Inconclusive,
}

public enum Severity { Info, Warning, Critical }

public sealed record Finding(string Area, string Detail, Severity Severity);

public sealed record Verdict(VerdictKind Kind, Severity Severity, string Summary, IReadOnlyList<Finding> Findings);
