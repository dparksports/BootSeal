namespace BootSeal.Core;

/// <summary>Snapshots the EFI System Partition contents. Implementations mount/unmount and require elevation.</summary>
public interface IEspFileSource
{
    IReadOnlyList<FileRecord> Snapshot();
}

/// <summary>Snapshot plus per-file PE-structure inspection, captured in a single ESP mount.</summary>
public sealed record EspSnapshotResult(IReadOnlyList<FileRecord> Files, IReadOnlyList<EspFileInspection> Inspections);

public interface IEspDeepSource
{
    EspSnapshotResult Capture();
}

/// <summary>Boot-time evidence from the TPM: PCR values and the per-file digests the boot chain measured into the TCG log.</summary>
public interface ITpmEvidenceSource
{
    bool IsAvailable { get; }
    PcrBank ReadPcrs();
    IReadOnlyList<TcgFileDigest> ReadBootMeasuredFiles();
}

public interface IBcdSource { BcdAudit? Capture(); }
public interface IWinReSource { WinReAudit? Capture(); }
public interface IGptSource { GptLayout? Capture(); }
public interface IUefiPolicySource { UefiPolicyState? Capture(); }
public interface IDeviceGuardSource { DeviceGuardState? Capture(); }
public interface IBitLockerProbe { int CountEventsSinceBoot(); }

/// <summary>Windows servicing context: KB ids for update correlation, UBR for servicing-level drift.</summary>
public interface IServicingProbe
{
    int? CurrentUbr();
    IReadOnlyList<string> RecentKbIds(int days);
}

/// <summary>An anchor that changes on every real boot (not on hibernate resume), so PCR baselines can be tied to a boot session.</summary>
public interface IBootAnchor
{
    string CurrentBootKey();
}
