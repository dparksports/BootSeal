using System.Text;
using BootSeal.Core;
using Xunit;

namespace BootSeal.Tests;

public class AnomalyRulesTests
{
    private static FileRecord F(string path, long size = 100, string? sha = null) =>
        new(path, size, sha ?? "AA");

    private static EvidenceBundle Bundle(
        IReadOnlyList<FileRecord>? esp = null,
        IReadOnlyList<EspFileInspection>? inspections = null,
        GptLayout? gpt = null,
        WinReAudit? winre = null,
        BcdAudit? bcd = null) => new(
        "boot1", DateTime.UtcNow,
        esp ?? [], inspections ?? [], [], null, false, bcd, winre, gpt, null, null, 0, []);

    private static GptLayout Layout(params (int index, string typeGuid, ulong first, ulong last, string name)[] parts) =>
        new("gpthash",
            parts.Select(p => new GptPartition(p.index, p.first, p.last, p.typeGuid, p.name)).ToList(),
            512);

    private const string EfiType = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    private const string MsrType = "e3c9e316-0b5c-4db8-b17d-8ca9db18b1d5";

    // ---------------------------------------------------------------- ESP

    [Fact]
    public void UnknownEfiFolder_IsFlagged()
    {
        var findings = AnomalyRules.ScanEsp([F("efi\\unknownvendor\\tool.efi")], []);
        Assert.Contains(findings, f => f.Area == "anomaly" && f.Detail.Contains("unknownvendor"));
    }

    [Fact]
    public void KnownFolders_AreNotFlagged()
    {
        var files = new[] { F("efi\\microsoft\\boot\\bootmgfw.efi"), F("efi\\boot\\bootx64.efi") };
        Assert.Empty(AnomalyRules.ScanEsp(files, []));
    }

    [Fact]
    public void NonAsciiPath_IsFlagged()
    {
        // Cyrillic 'о' inside what looks like "microsoft" - classic homoglyph.
        var homoglyph = "efi\\micros" + (char)0x043E + "ft\\boot\\bootmgfw.efi";
        var findings = AnomalyRules.ScanEsp([F(homoglyph)], []);
        Assert.Contains(findings, f => f.Detail.Contains("Non-ASCII"));
    }

    [Fact]
    public void LookalikeName_IsCritical()
    {
        var findings = AnomalyRules.ScanEsp([F("efi\\microsoft\\boot\\botmgfw.efi")], []);
        Assert.Contains(findings, f => f.Severity == Severity.Critical && f.Detail.Contains("nearly identical"));
    }

    [Fact]
    public void ScriptOnEsp_IsCritical()
    {
        var findings = AnomalyRules.ScanEsp([F("efi\\microsoft\\boot\\stage2.ps1")], []);
        Assert.Contains(findings, f => f.Severity == Severity.Critical && f.Detail.Contains(".ps1"));
    }

    [Fact]
    public void OversizedStash_IsFlagged()
    {
        var findings = AnomalyRules.ScanEsp([F("efi\\microsoft\\boot\\payload.bin", size: 60 * 1024 * 1024)], []);
        Assert.Contains(findings, f => f.Detail.Contains("Stash candidate"));
    }

    [Fact]
    public void WritableExecutableSection_IsCritical()
    {
        var inspection = new EspFileInspection(
            "efi\\microsoft\\boot\\bootmgfw.efi",
            new PeInspection(true, true, AnyWritableExecutableSection: true, 4, 0x1000));
        var findings = AnomalyRules.ScanEsp([F("efi\\microsoft\\boot\\bootmgfw.efi")], [inspection]);
        Assert.Contains(findings, f => f.Severity == Severity.Critical && f.Detail.Contains("writable AND executable"));
    }

    [Fact]
    public void UnsignedMicrosoftBootBinary_IsWarning()
    {
        var inspection = new EspFileInspection(
            "efi\\microsoft\\boot\\bootmgfw.efi",
            new PeInspection(true, HasSecurityDirectory: false, false, 4, 0x1000));
        var findings = AnomalyRules.ScanEsp([F("efi\\microsoft\\boot\\bootmgfw.efi")], [inspection]);
        Assert.Contains(findings, f => f.Severity == Severity.Warning && f.Detail.Contains("unsigned PE"));
    }

    [Fact]
    public void Levenshtein_IsSane()
    {
        Assert.Equal(0, AnomalyRules.Levenshtein("bootmgfw.efi", "bootmgfw.efi"));
        Assert.Equal(1, AnomalyRules.Levenshtein("bootmgfw.efi", "botmgfw.efi"));
        Assert.True(AnomalyRules.Levenshtein("bootmgfw.efi", "totally-different.bin") > 2);
    }

    // ---------------------------------------------------------------- GPT

    [Fact]
    public void InflatedMsr_IsCritical()
    {
        // 300000 sectors x 512 B = ~146 MB, well above the 128 MB healthy ceiling.
        var layout = Layout((1, EfiType, 2048, 4095, "EFI system partition"),
                            (2, MsrType, 4096, 302143, "Microsoft reserved partition"));
        var findings = AnomalyRules.ScanGpt(layout);
        Assert.Contains(findings, f => f.Severity == Severity.Critical && f.Detail.Contains("MSR"));
    }

    [Fact]
    public void StockMsr_Passes()
    {
        var layout = Layout((1, EfiType, 2048, 4095, "EFI system partition"),
                            (2, MsrType, 4096, 4096 + 32767, "Microsoft reserved partition")); // 16 MB
        Assert.DoesNotContain(AnomalyRules.ScanGpt(layout), f => f.Detail.Contains("MSR"));
    }

    [Fact]
    public void UnknownPartitionType_IsFlagged()
    {
        var layout = Layout((1, EfiType, 2048, 4095, "EFI"),
                            (2, "01234567-89ab-cdef-0123-456789abcdef", 4096, 8191, "mystery"));
        var findings = AnomalyRules.ScanGpt(layout);
        Assert.Contains(findings, f => f.Detail.Contains("unrecognized type GUID"));
    }

    [Fact]
    public void UnallocatedGap_IsFlagged()
    {
        var layout = Layout((1, EfiType, 2048, 4095, "EFI"),
                            (2, MsrType, 8192, 12287, "MSR")); // 4096-sector gap = 2 MiB
        var findings = AnomalyRules.ScanGpt(layout);
        Assert.Contains(findings, f => f.Detail.Contains("unallocated gap"));
    }

    [Fact]
    public void MultipleEfiPartitions_AreFlagged()
    {
        var layout = Layout((1, EfiType, 2048, 4095, "EFI"),
                            (2, EfiType, 4096, 6143, "EFI clone"));
        var findings = AnomalyRules.ScanGpt(layout);
        Assert.Contains(findings, f => f.Detail.Contains("2 EFI System Partitions"));
    }

    // ---------------------------------------------------------------- WinRE

    [Fact]
    public void TinyWinRe_IsCritical()
    {
        var winre = new WinReAudit("Enabled", "loc", "AA", ImageSize: 1_000_000, null); // ~1 MB
        var findings = AnomalyRules.ScanWinRe(winre, null);
        Assert.Contains(findings, f => f.Severity == Severity.Critical && f.Detail.Contains("tiny winre.wim is likely replaced"));
    }

    [Fact]
    public void HealthyWinRe_Passes()
    {
        var winre = new WinReAudit("Enabled", "loc", "AA", ImageSize: 500_000_000, null);
        Assert.Empty(AnomalyRules.ScanWinRe(winre, null));
    }

    // ---------------------------------------------------------------- BCD

    [Fact]
    public void TestSigningLoadOptions_IsCritical()
    {
        var bcd = new BcdAudit("bcdhash", new Dictionary<string, string> { ["{default}::loadoptions"] = "testsigning" });
        var findings = AnomalyRules.ScanBcd(bcd);
        Assert.Contains(findings, f => f.Severity == Severity.Critical && f.Detail.Contains("signature enforcement"));
    }

    [Fact]
    public void HypervisorOff_IsWarning()
    {
        var bcd = new BcdAudit("bcdhash", new Dictionary<string, string> { ["{default}::hypervisorlaunchtype"] = "Off" });
        var findings = AnomalyRules.ScanBcd(bcd);
        Assert.Contains(findings, f => f.Severity == Severity.Warning);
    }

    // ---------------------------------------------------------------- allow-list

    [Fact]
    public void AllowListedFolder_IsNotFlagged()
    {
        var files = new[] { F("efi\\ubuntu\\grubx64.efi") };
        var without = AnomalyRules.ScanEsp(files, []);
        Assert.NotEmpty(without);

        var allowList = new BootAllowList(["ubuntu"], []);
        var with = AnomalyRules.ScanEsp(files, [], allowList);
        Assert.DoesNotContain(with, f => f.Detail.Contains("ubuntu"));
    }

    [Fact]
    public void AllowListedGuid_IsNotFlagged()
    {
        var custom = "01234567-89ab-cdef-0123-456789abcdef";
        var layout = Layout((1, EfiType, 2048, 4095, "EFI"), (2, custom, 4096, 8191, "custom"));
        Assert.Contains(AnomalyRules.ScanGpt(layout), f => f.Detail.Contains("unrecognized type GUID"));

        var allowList = new BootAllowList([], [custom]);
        Assert.DoesNotContain(AnomalyRules.ScanGpt(layout, allowList), f => f.Detail.Contains("unrecognized type GUID"));
    }

    [Fact]
    public void AllowList_DoesNotSilenceStructuralRules()
    {
        // Declaring a folder trusted must not also silence a writable+executable section in it.
        var inspection = new EspFileInspection(
            "efi\\ubuntu\\grubx64.efi", new PeInspection(true, false, true, 4, 0x1000));
        var allowList = new BootAllowList(["ubuntu"], []);
        var findings = AnomalyRules.ScanEsp([F("efi\\ubuntu\\grubx64.efi")], [inspection], allowList);
        Assert.Contains(findings, f => f.Severity == Severity.Critical && f.Detail.Contains("writable AND executable"));
    }

    [Fact]
    public void Engine_AppliesAllowList()
    {
        // Dual-boot ESP: without the allow-list this lands in AnomalyDetected-level findings;
        // with it, the unknown-folder warning disappears (nothing critical remains).
        var bundle = Bundle(esp: [F("efi\\ubuntu\\grubx64.efi")]);
        Assert.NotEmpty(AnomalyRules.ScanAll(bundle));
        Assert.Empty(AnomalyRules.ScanAll(bundle, new BootAllowList(["ubuntu"], [])));
    }

    // ---------------------------------------------------------------- integration

    [Fact]
    public void CleanBundle_HasNoAnomalies()
    {
        var findings = AnomalyRules.ScanAll(Bundle(
            esp: [F("efi\\microsoft\\boot\\bootmgfw.efi"), F("efi\\boot\\bootx64.efi")],
            gpt: Layout((1, EfiType, 2048, 4095, "EFI"), (2, MsrType, 4096, 4096 + 32767, "MSR"))));
        Assert.Empty(findings);
    }

    [Fact]
    public void ScanAll_AggregatesAcrossAreas()
    {
        var findings = AnomalyRules.ScanAll(Bundle(
            esp: [F("efi\\evil\\stage.efi")],
            gpt: Layout((1, EfiType, 2048, 4095, "EFI"), (2, MsrType, 4096, 4096 + 500000, "MSR"))));
        Assert.Contains(findings, f => f.Detail.Contains("unknownvendor") == false && f.Detail.Contains("evil"));
        Assert.Contains(findings, f => f.Detail.Contains("MSR"));
    }
}
