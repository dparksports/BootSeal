using System.Text;

namespace BootSeal.Core;

/// <summary>PE-structure observation for one ESP file, produced by the platform layer.</summary>
public sealed record EspFileInspection(string Path, PeInspection Inspection);

/// <summary>
/// Baseline-free anomaly heuristics over the boot partitions: patterns that look wrong
/// regardless of any stored reference. These run inside every verify and standalone via
/// `BootSeal scan` - they are the answer to "what if there is no baseline yet?".
///
/// Rule families:
///   - ESP inventory: unknown EFI folders, homoglyph/lookalike names, files that do not
///     belong (scripts, autorun), oversized stashes
///   - PE structure: writable+executable sections, unsigned boot binaries
///   - GPT geometry: inflated MSR (stashing), unallocated gaps, unknown partition types
///   - WinRE: implausible winre.wim size, registered-but-unhashable
///   - BCD semantics: testsigning / nointegritychecks / recovery disabled (best-effort,
///     text keys are localized - the raw store hash remains the locale-free signal)
/// </summary>
public static class AnomalyRules
{
    // EFI folder names that are normal on a healthy system.
    private static readonly HashSet<string> KnownEfiFolders = new(StringComparer.Ordinal) { "microsoft", "boot" };

    // Files that have no business on an ESP.
    private static readonly string[] SuspiciousExtensions =
        [".ps1", ".bat", ".cmd", ".vbs", ".js", ".exe", ".dll", ".sys", ".tmp"];

    private const long OneMiB = 1024 * 1024;
    private const long MsrMaxHealthyBytes = 128 * OneMiB;   // stock MSR is 16 MB
    private const long EspStashThresholdBytes = 50 * OneMiB;
    private const long WinReMinHealthyBytes = 10 * OneMiB;  // stock winre.wim is hundreds of MB
    private const long WinReMaxHealthyBytes = 4L * 1024 * OneMiB;
    private const long GapWarnBytes = 1 * OneMiB;

    public static IReadOnlyList<Finding> ScanAll(EvidenceBundle bundle, BootAllowList? allowList = null)
    {
        var findings = new List<Finding>();
        findings.AddRange(ScanEsp(bundle.EspFiles, bundle.EspInspections, allowList));
        findings.AddRange(ScanGpt(bundle.Gpt, allowList));
        findings.AddRange(ScanWinRe(bundle.WinRe, bundle.Gpt));
        findings.AddRange(ScanBcd(bundle.Bcd));
        return findings;
    }

    // ---------------------------------------------------------------- ESP

    public static IReadOnlyList<Finding> ScanEsp(
        IReadOnlyList<FileRecord> files, IReadOnlyList<EspFileInspection> inspections, BootAllowList? allowList = null)
    {
        var findings = new List<Finding>();
        var inspectionsByPath = inspections.ToDictionary(i => i.Path, i => i, StringComparer.Ordinal);

        foreach (var file in files)
        {
            // 1. Unknown top-level EFI folders (OEM tools and declared dual-boot loaders are
            //    legitimate - Warning, not Critical; the allow-list covers intentional ones).
            var parts = file.Path.Split('\\');
            if (parts.Length >= 2 && parts[0] == "efi" &&
                !KnownEfiFolders.Contains(parts[1]) &&
                allowList?.AllowsFolder(parts[1]) != true)
                findings.Add(new Finding("anomaly",
                    $"Unknown EFI folder '\\EFI\\{parts[1]}\\' contains '{file.Path}'. OEM tools are legitimate; " +
                    "anything else is worth identifying.", Severity.Warning));

            // 2. Homoglyph / non-ASCII names (visual lookalikes).
            if (file.Path.Any(c => c > 127))
                findings.Add(new Finding("anomaly",
                    $"Non-ASCII characters in ESP path '{file.Path}' - possible visual lookalike of a real name.",
                    Severity.Warning));

            // 3. Typosquats of critical names (bootmqr.efi, bootx66.efi, ...).
            var leaf = parts[^1];
            foreach (var critical in new[] { "bootmgfw.efi", "bootx64.efi", "bcd" })
                if (leaf != critical && leaf.Length >= 5 && Levenshtein(leaf.ToLowerInvariant(), critical) <= 2)
                {
                    findings.Add(new Finding("anomaly",
                        $"'{leaf}' is nearly identical in name to '{critical}' - lookalike staging.", Severity.Critical));
                    break;
                }

            // 4. Files that do not belong on an ESP.
            var ext = System.IO.Path.GetExtension(leaf).ToLowerInvariant();
            if (SuspiciousExtensions.Contains(ext))
                findings.Add(new Finding("anomaly",
                    $"'{file.Path}' ({file.Size} bytes) - {ext} files are not part of any normal ESP layout.",
                    ext == ".exe" || ext == ".dll" ? Severity.Warning : Severity.Critical));

            // 5. Oversized stashes (a healthy ESP holds a few MB of boot files).
            if (file.Size > EspStashThresholdBytes && ext != ".wim")
                findings.Add(new Finding("anomaly",
                    $"'{file.Path}' is {file.Size / OneMiB} MB - far larger than any normal ESP component. Stash candidate.",
                    Severity.Warning));

            // 6. PE structure flags.
            if (inspectionsByPath.TryGetValue(file.Path, out var inspection))
            {
                if (inspection.Inspection.IsPe && inspection.Inspection.AnyWritableExecutableSection)
                    findings.Add(new Finding("anomaly",
                        $"'{file.Path}' has a writable AND executable PE section - the shape of a patched or " +
                        "fabricated boot image. No legitimate Windows boot component looks like this.", Severity.Critical));
                else if (inspection.Inspection.IsPe && !inspection.Inspection.HasSecurityDirectory &&
                         file.Path.StartsWith("efi\\microsoft\\"))
                    findings.Add(new Finding("anomaly",
                        $"'{file.Path}' is an unsigned PE in the Microsoft boot folder - Microsoft boot binaries " +
                        "carry Authenticode signatures.", Severity.Warning));
            }
        }

        return findings;
    }

    // ---------------------------------------------------------------- GPT

    public static IReadOnlyList<Finding> ScanGpt(GptLayout? layout, BootAllowList? allowList = null)
    {
        if (layout is null) return Array.Empty<Finding>();
        var findings = new List<Finding>();
        long sector = Math.Max(1, layout.SectorSize);

        foreach (var p in layout.Partitions)
        {
            var sizeBytes = unchecked((long)(p.LastLba - p.FirstLba + 1)) * sector;

            if (GptPartitionTypes.Describe(p.TypeGuid) == "Microsoft Reserved (MSR)" && sizeBytes > MsrMaxHealthyBytes)
                findings.Add(new Finding("anomaly",
                    $"MSR partition is {sizeBytes / OneMiB} MB (stock is 16 MB). An inflated MSR is a known payload stash.",
                    Severity.Critical));

            if (!GptPartitionTypes.IsKnown(p.TypeGuid) && allowList?.AllowsGuid(p.TypeGuid) != true)
                findings.Add(new Finding("anomaly",
                    $"Partition {p.Index} has unrecognized type GUID {p.TypeGuid} ('{p.Name}'), {sizeBytes / OneMiB} MB.",
                    Severity.Warning));
        }

        var esp = layout.Partitions.Count(p => GptPartitionTypes.Describe(p.TypeGuid) == "EFI System");
        if (esp == 0)
            findings.Add(new Finding("anomaly", "No EFI System Partition found - unusual for a UEFI/GPT Windows system.", Severity.Warning));
        if (esp > 1)
            findings.Add(new Finding("anomaly", $"{esp} EFI System Partitions found - extra ESPs can shadow the real boot path.", Severity.Warning));

        // Unallocated gaps between consecutive partitions: classic stash space.
        var ordered = layout.Partitions.OrderBy(p => p.FirstLba).ToList();
        for (int i = 1; i < ordered.Count; i++)
        {
            var gapLbas = unchecked((long)ordered[i].FirstLba) - unchecked((long)ordered[i - 1].LastLba) - 1;
            var gapBytes = gapLbas * sector;
            if (gapBytes >= GapWarnBytes)
                findings.Add(new Finding("anomaly",
                    $"{gapBytes / OneMiB} MB unallocated gap between partitions {i} and {i + 1} - raw sectors no file " +
                    "system tracks. Known hiding place for stage-2 payloads.", Severity.Warning));
        }

        return findings;
    }

    // ---------------------------------------------------------------- WinRE

    public static IReadOnlyList<Finding> ScanWinRe(WinReAudit? winre, GptLayout? layout)
    {
        if (winre is null) return Array.Empty<Finding>();
        var findings = new List<Finding>();

        if (winre.Status.Equals("Enabled", StringComparison.OrdinalIgnoreCase) && winre.ImageSha256 is null)
            findings.Add(new Finding("anomaly",
                "WinRE is enabled but winre.wim could not be located or hashed. Investigate `reagentc /info`.", Severity.Warning));

        if (winre.ImageSize is long size && size > 0)
        {
            if (size < WinReMinHealthyBytes)
                findings.Add(new Finding("anomaly",
                    $"winre.wim is only {size / OneMiB} MB - stock images are hundreds of MB. A tiny winre.wim is likely replaced.",
                    Severity.Critical));
            if (size > WinReMaxHealthyBytes)
                findings.Add(new Finding("anomaly",
                    $"winre.wim is {size / OneMiB} MB - implausibly large. Possible appended payload.", Severity.Warning));
        }

        if (winre.Status.Equals("Enabled", StringComparison.OrdinalIgnoreCase) &&
            layout is not null &&
            !layout.Partitions.Any(p => GptPartitionTypes.Describe(p.TypeGuid) == "Windows Recovery"))
            findings.Add(new Finding("anomaly",
                "WinRE reports enabled but no Windows Recovery partition exists in the GPT - WinRE may live on C: " +
                "(a legitimate configuration worth confirming) or the recovery partition was removed.", Severity.Info));

        return findings;
    }

    // ---------------------------------------------------------------- BCD (best-effort, English keys)

    public static IReadOnlyList<Finding> ScanBcd(BcdAudit? bcd)
    {
        if (bcd is null) return Array.Empty<Finding>();
        var findings = new List<Finding>();

        foreach (var (key, value) in bcd.Entries)
        {
            var k = key.ToLowerInvariant();
            var v = value.Trim();

            if (k.EndsWith("loadoptions") && (v.Contains("testsigning", StringComparison.OrdinalIgnoreCase) ||
                                             v.Contains("nointegritychecks", StringComparison.OrdinalIgnoreCase)))
                findings.Add(new Finding("anomaly",
                    $"BCD load options '{v}' disable driver signature enforcement - kernel implants load freely this way.",
                    Severity.Critical));
            else if (k.EndsWith("hypervisorlaunchtype") && v.Equals("off", StringComparison.OrdinalIgnoreCase))
                findings.Add(new Finding("anomaly",
                    "BCD disables hypervisor launch - this also disables VBS/HVCI at the boot level.", Severity.Warning));
            else if (k.EndsWith("recoveryenabled") && v.Equals("No", StringComparison.OrdinalIgnoreCase))
                findings.Add(new Finding("anomaly",
                    "BCD disables the recovery environment - anti-forensics or a leftover hardening change.", Severity.Warning));
        }

        return findings;
    }

    // ---------------------------------------------------------------- helpers

    internal static int Levenshtein(string a, string b)
    {
        if (a.Length == 0) return b.Length;
        if (b.Length == 0) return a.Length;
        var prev = new int[b.Length + 1];
        var cur = new int[b.Length + 1];
        for (int j = 0; j <= b.Length; j++) prev[j] = j;
        for (int i = 1; i <= a.Length; i++)
        {
            cur[0] = i;
            for (int j = 1; j <= b.Length; j++)
                cur[j] = Math.Min(Math.Min(cur[j - 1] + 1, prev[j] + 1),
                    prev[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
            (prev, cur) = (cur, prev);
        }
        return prev[b.Length];
    }
}
