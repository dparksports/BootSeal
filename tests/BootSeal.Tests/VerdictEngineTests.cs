using System.Security.Cryptography;
using System.Text;
using BootSeal.Core;
using Xunit;

namespace BootSeal.Tests;

public class VerdictEngineTests
{
    private static readonly string H1 = Sha("bootmgfw");
    private static readonly string H2 = Sha("bcd");
    private static readonly string H3 = Sha("something-else");

    private static string Sha(string input) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(input)));

    private static PcrBank Pcrs(int seed = 0) => new(
        Enumerable.Range(0, 8).ToDictionary(i => i, i => Sha($"pcr{i}-v{seed}")));

    /// <summary>PCRs matching the baseline except for the given indices.</summary>
    private static PcrBank PcrsExcept(params int[] drifted) => new(
        Enumerable.Range(0, 8).ToDictionary(
            i => i, i => drifted.Contains(i) ? Sha($"pcr{i}-drifted") : Sha($"pcr{i}-v0")));

    private static FileRecord[] DefaultEsp() =>
    [
        new("efi\\microsoft\\boot\\bootmgfw.efi", 100, H1),
        new("efi\\microsoft\\boot\\bcd", 10, H2),
    ];

    private static IReadOnlyList<TcgFileDigest> TcgClean() =>
    [
        new("efi\\microsoft\\boot\\bootmgfw.efi", H1, 4, TcgLogParser.EvEfiBootServicesApplication),
        new("efi\\microsoft\\boot\\bcd", H2, 5, TcgLogParser.EvEfiBootServicesApplication),
    ];

    private static readonly UefiPolicyState UefiState =
        new(true, false, ["THUMB1"], 210, Sha("dbx-blob"), Sha("db-blob"));

    private static readonly BcdAudit BcdState = new(Sha("bcd-store"), new Dictionary<string, string>());
    private static readonly WinReAudit WinReState = new("Enabled", "loc", Sha("winre"), 500_000_000, Sha("reagent"));
    private static readonly GptLayout GptState = new(Sha("gpt"), [new GptPartition(1, 2048, 4095, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "EFI system partition")]);
    private static readonly DeviceGuardState GuardState = new(2, ["HVCI (Memory Integrity)"]);

    private static BaselineManifest Baseline(
        FileRecord[]? esp = null, PcrBank? pcrs = null, BcdAudit? bcd = null, WinReAudit? winre = null,
        GptLayout? gpt = null, UefiPolicyState? uefi = null, DeviceGuardState? dg = null, int ubr = 0) => new(
        1, DateTime.UtcNow, "test", "test", "boot1",
        pcrs ?? Pcrs(0), esp ?? DefaultEsp(), bcd ?? BcdState, winre ?? WinReState,
        gpt ?? GptState, uefi ?? UefiState, dg ?? GuardState, null, ubr);

    private static EvidenceBundle Evidence(
        IReadOnlyList<TcgFileDigest>? tcg = null, FileRecord[]? esp = null, PcrBank? pcrs = null,
        bool tpmAvailable = true, BcdAudit? bcd = null, WinReAudit? winre = null, GptLayout? gpt = null,
        UefiPolicyState? uefi = null, DeviceGuardState? dg = null,
        IReadOnlyList<EspFileInspection>? inspections = null,
        IReadOnlyList<string>? recentUpdates = null, int? ubr = null, bool offlineContext = false) => new(
        "boot2", DateTime.UtcNow, esp ?? DefaultEsp(), inspections ?? [], tcg ?? TcgClean(), pcrs ?? Pcrs(0),
        tpmAvailable, bcd ?? BcdState, winre ?? WinReState, gpt ?? GptState, uefi ?? UefiState,
        dg ?? GuardState, 0, Array.Empty<string>(), recentUpdates ?? [], ubr, offlineContext);

    [Fact]
    public void NoBaseline_ReturnsBaselineMissing()
    {
        var verdict = VerdictEngine.Evaluate(null, Evidence());
        Assert.Equal(VerdictKind.BaselineMissing, verdict.Kind);
    }

    [Fact]
    public void NoBaselineWithCriticalAnomaly_ReturnsAnomalyDetected()
    {
        // Writable+executable section in a boot binary - a critical pattern that needs no baseline.
        var inspections = new[]
        {
            new EspFileInspection("efi\\microsoft\\boot\\bootmgfw.efi",
                new PeInspection(true, true, true, 4, 0x1000)),
        };
        var verdict = VerdictEngine.Evaluate(null, Evidence(inspections: inspections));
        Assert.Equal(VerdictKind.AnomalyDetected, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
    }

    [Fact]
    public void CleanBaselineWithCriticalAnomaly_ReturnsAnomalyDetected()
    {
        var inspections = new[]
        {
            new EspFileInspection("efi\\microsoft\\boot\\bootmgfw.efi",
                new PeInspection(true, true, true, 4, 0x1000)),
        };
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(inspections: inspections));
        Assert.Equal(VerdictKind.AnomalyDetected, verdict.Kind);
    }

    [Fact]
    public void EverythingMatches_ReturnsClean()
    {
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence());
        Assert.Equal(VerdictKind.Clean, verdict.Kind);
        Assert.Equal(Severity.Info, verdict.Severity);
    }

    [Fact]
    public void EspFileChangedAfterBoot_ReturnsTamperedSinceBoot()
    {
        // TCG measured H1 for bootmgfw, but the file now hashes to H3.
        var esp = new[] { new FileRecord("efi\\microsoft\\boot\\bootmgfw.efi", 100, H3),
                          new FileRecord("efi\\microsoft\\boot\\bcd", 10, H2) };
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(esp: esp));
        Assert.Equal(VerdictKind.TamperedSinceBoot, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
        Assert.Contains(verdict.Findings, f => f.Severity == Severity.Critical && f.Area == "boot-measured");
    }

    [Fact]
    public void MeasuredFileMissingFromEsp_IsInfoNotCritical()
    {
        // Recovery boot measures winre.wim from the recovery partition - it appears in
        // the TCG log but never in the ESP snapshot. Not a tamper signal.
        var tcg = TcgClean()
            .Append(new TcgFileDigest("recovery\\windowsre\\winre.wim", H3, 4, TcgLogParser.EvEfiBootServicesApplication))
            .ToArray();
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(tcg: tcg));
        Assert.Equal(VerdictKind.Clean, verdict.Kind);
        Assert.Contains(verdict.Findings, f => f.Area == "boot-measured" && f.Severity == Severity.Info);
    }

    [Fact]
    public void PcrDriftWithMatchingFiles_IsBootChainChanged_Warning()
    {
        // Update shape: ESP files changed, TCG digests match the new files, PCRs moved.
        var esp = new[] { new FileRecord("efi\\microsoft\\boot\\bootmgfw.efi", 100, H3),
                          new FileRecord("efi\\microsoft\\boot\\bcd", 10, H2) };
        var tcg = new[] { new TcgFileDigest("efi\\microsoft\\boot\\bootmgfw.efi", H3, 4, TcgLogParser.EvEfiBootServicesApplication),
                          new TcgFileDigest("efi\\microsoft\\boot\\bcd", H2, 5, TcgLogParser.EvEfiBootServicesApplication) };
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(tcg: tcg, esp: esp, pcrs: Pcrs(1)));
        Assert.Equal(VerdictKind.BootChainChanged, verdict.Kind);
        Assert.Equal(Severity.Warning, verdict.Severity);
    }

    [Fact]
    public void FirmwarePcrDriftWithUntouchedFiles_IsCritical()
    {
        // The scary shape: only firmware PCRs moved, disk identical. Firmware update or implant.
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(pcrs: PcrsExcept(0)));
        Assert.Equal(VerdictKind.FirmwareChanged, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
    }

    [Fact]
    public void SecureBootTurnedOff_IsPolicyRegression()
    {
        var uefi = UefiState with { SecureBoot = false };
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(uefi: uefi));
        Assert.Equal(VerdictKind.PolicyRegression, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
    }

    [Fact]
    public void SetupMode_IsPolicyRegression()
    {
        var uefi = UefiState with { SetupMode = true };
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(uefi: uefi));
        Assert.Equal(VerdictKind.PolicyRegression, verdict.Kind);
    }

    [Fact]
    public void DbCertChange_IsPolicyChanged_Warning()
    {
        var uefi = UefiState with { DbCertThumbprints = ["THUMB1", "ATTACKER-CA"] };
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(uefi: uefi));
        Assert.Equal(VerdictKind.PolicyChanged, verdict.Kind);
        Assert.Equal(Severity.Warning, verdict.Severity);
    }

    [Fact]
    public void UnknownEspFileAdded_IsCriticalDrift()
    {
        var esp = DefaultEsp().Append(new FileRecord("efi\\evil.sys", 5, H3)).ToArray();
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(esp: esp));
        Assert.Equal(VerdictKind.BaselineDrift, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
        Assert.Contains(verdict.Findings, f => f.Area == "esp" && f.Severity == Severity.Critical);
    }

    [Fact]
    public void WinReImageChanged_IsCriticalDrift()
    {
        var winre = WinReState with { ImageSha256 = H3 };
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(winre: winre));
        Assert.Equal(VerdictKind.BaselineDrift, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
        Assert.Contains(verdict.Findings, f => f.Area == "winre");
    }

    [Fact]
    public void PartitionLayoutChanged_IsCriticalDrift()
    {
        var gpt = new GptLayout(Sha("gpt-v2"),
        [
            new GptPartition(1, 2048, 4095, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "EFI system partition"),
            new GptPartition(2, 4096, 4111, "e3c9e316-0b5c-4db8-b17d-8ca9db18b1d5", "Microsoft reserved partition"),
        ]);
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(gpt: gpt));
        Assert.Equal(VerdictKind.BaselineDrift, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
        Assert.Contains(verdict.Findings, f => f.Area == "gpt" && f.Severity == Severity.Critical);
    }

    [Fact]
    public void BcdChangedWithoutPcrDrift_IsWarningDrift()
    {
        var bcd = new BcdAudit(Sha("bcd-store-v2"), new Dictionary<string, string>());
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(bcd: bcd));
        Assert.Equal(VerdictKind.BaselineDrift, verdict.Kind);
        Assert.Equal(Severity.Warning, verdict.Severity);
    }

    [Fact]
    public void TpmUnavailableWithCleanDisk_IsInconclusive()
    {
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(tpmAvailable: false, pcrs: null));
        Assert.Equal(VerdictKind.Inconclusive, verdict.Kind);
        Assert.Equal(Severity.Warning, verdict.Severity);
    }

    [Fact]
    public void TpmUnavailableWithDiskDrift_StillReportsCriticalDrift()
    {
        var esp = DefaultEsp().Append(new FileRecord("efi\\evil.sys", 5, H3)).ToArray();
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(esp: esp, tpmAvailable: false, pcrs: null));
        Assert.Equal(VerdictKind.BaselineDrift, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
    }

    [Fact]
    public void VbsRegression_IsWarning()
    {
        var dg = new DeviceGuardState(0, []);
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(dg: dg));
        Assert.Equal(VerdictKind.Clean, verdict.Kind); // VBS alone does not flip the kind
        Assert.Contains(verdict.Findings, f => f.Area == "vbs" && f.Severity == Severity.Warning);
    }

    // ---------------------------------------------------------------- tier 3: servicing correlation, guidance, offline

    private static (PcrBank Pcrs, TcgFileDigest[] Tcg, FileRecord[] Esp) UpdateShapedDrift(string bootmgrHash)
    {
        var pcrs = new PcrBank(Enumerable.Range(0, 8).ToDictionary(i => i, i => Sha($"pcr{i}-updated")));
        var esp = new[] { new FileRecord("efi\\microsoft\\boot\\bootmgfw.efi", 100, bootmgrHash),
                          new FileRecord("efi\\microsoft\\boot\\bcd", 10, H2) };
        var tcg = new[] { new TcgFileDigest("efi\\microsoft\\boot\\bootmgfw.efi", bootmgrHash, 4, TcgLogParser.EvEfiBootServicesApplication),
                          new TcgFileDigest("efi\\microsoft\\boot\\bcd", H2, 5, TcgLogParser.EvEfiBootServicesApplication) };
        return (pcrs, tcg, esp);
    }

    [Fact]
    public void BootChainChanged_AfterRecentUpdates_SummaryNamesKbs()
    {
        var (pcrs, tcg, esp) = UpdateShapedDrift(H3);
        var verdict = VerdictEngine.Evaluate(
            Baseline(), Evidence(tcg: tcg, esp: esp, pcrs: pcrs, recentUpdates: ["KB5034441", "KB5025885"]));
        Assert.Equal(VerdictKind.BootChainChanged, verdict.Kind);
        Assert.Contains("KB5034441", verdict.Summary);
    }

    [Fact]
    public void BootChainChanged_WithNoUpdates_IsMarkedUnexplained()
    {
        var (pcrs, tcg, esp) = UpdateShapedDrift(H3);
        var verdict = VerdictEngine.Evaluate(
            Baseline(), Evidence(tcg: tcg, esp: esp, pcrs: pcrs, recentUpdates: []));
        Assert.Equal(VerdictKind.BootChainChanged, verdict.Kind);
        Assert.Contains("UNEXPLAINED", verdict.Summary);
    }

    [Fact]
    public void UbrChange_IsReported()
    {
        var verdict = VerdictEngine.Evaluate(Baseline(ubr: 1000), Evidence(ubr: 1234));
        Assert.Contains(verdict.Findings, f => f.Area == "servicing" && f.Detail.Contains("1000 -> 1234"));
    }

    [Fact]
    public void SecureBootRegression_CarriesEnablementGuidance()
    {
        var uefi = UefiState with { SecureBoot = false };
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(uefi: uefi));
        Assert.Contains(verdict.Findings, f => f.Area == "secureboot" && f.Detail.Contains("FIX:"));
    }

    [Fact]
    public void OfflineCleanDisk_IsCleanVerdict()
    {
        // WinPE companion: TPM unavailable, --offline set, disk matches baseline -> clean result.
        var verdict = VerdictEngine.Evaluate(
            Baseline(), Evidence(tpmAvailable: false, pcrs: null, offlineContext: true));
        Assert.Equal(VerdictKind.Clean, verdict.Kind);
        Assert.Contains(verdict.Findings, f => f.Area == "offline");
    }

    [Fact]
    public void OfflineDriftedDisk_IsBaselineDrift()
    {
        var esp = DefaultEsp().Append(new FileRecord("efi\\evil.sys", 5, H3)).ToArray();
        var verdict = VerdictEngine.Evaluate(
            Baseline(), Evidence(esp: esp, tpmAvailable: false, pcrs: null, offlineContext: true));
        Assert.Equal(VerdictKind.BaselineDrift, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
    }

    [Fact]
    public void OfflineCleanDiskWithCriticalAnomaly_IsAnomalyDetected()
    {
        var inspections = new[]
        {
            new EspFileInspection("efi\\microsoft\\boot\\bootmgfw.efi",
                new PeInspection(true, true, true, 4, 0x1000)),
        };
        var verdict = VerdictEngine.Evaluate(
            Baseline(), Evidence(tpmAvailable: false, pcrs: null, offlineContext: true, inspections: inspections));
        Assert.Equal(VerdictKind.AnomalyDetected, verdict.Kind);
    }

    [Fact]
    public void IntegrityFailure_IsBaselineTampered()
    {
        var integrity = new BaselineIntegrity(
            SignaturePresent: true, SignatureValid: false, KeyFingerprint: "FP",
            ChainValid: true, ChainBreakIndex: null, GenesisMatchesBaseline: true);
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(), integrity);
        Assert.Equal(VerdictKind.BaselineTampered, verdict.Kind);
        Assert.Equal(Severity.Critical, verdict.Severity);
    }

    [Fact]
    public void BrokenChain_IsBaselineTampered()
    {
        var integrity = new BaselineIntegrity(
            SignaturePresent: true, SignatureValid: true, KeyFingerprint: "FP",
            ChainValid: false, ChainBreakIndex: 2, GenesisMatchesBaseline: true);
        var verdict = VerdictEngine.Evaluate(Baseline(), Evidence(), integrity);
        Assert.Equal(VerdictKind.BaselineTampered, verdict.Kind);
        Assert.Contains("entry 2", verdict.Summary);
    }
}
