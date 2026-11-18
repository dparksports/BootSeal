using System.Text;

namespace BootSeal.Core;

/// <summary>
/// The "tampered since last boot?" decision tree. Three independent comparisons, each with a different meaning:
///   1. current ESP files vs this boot's TCG measurements  -> tampered SINCE boot (post-boot write)
///   2. current PCRs vs baseline PCRs                      -> different chain executed at boot (bootkit/firmware/update)
///   3. current on-disk state vs baseline                  -> stored drift (payloads, WinRE, partitions) even if never executed
/// </summary>
public static class VerdictEngine
{
    public static Verdict Evaluate(BaselineManifest? baseline, EvidenceBundle now, BaselineIntegrity? integrity = null, BootAllowList? allowList = null)
    {
        // Baseline-free anomaly heuristics run always - they work even before a baseline exists.
        var anomalyFindings = AnomalyRules.ScanAll(now, allowList);
        var criticalAnomaly = anomalyFindings.Any(f => f.Severity == Severity.Critical);

        if (baseline is null)
            return criticalAnomaly
                ? new Verdict(VerdictKind.AnomalyDetected, Severity.Critical,
                    "Critical partition anomalies detected (no baseline yet - run `BootSeal baseline` once the machine is confirmed healthy).",
                    anomalyFindings)
                : new Verdict(VerdictKind.BaselineMissing, Severity.Info,
                    "No baseline exists yet. Run `BootSeal baseline` on a machine you trust to create one.",
                    anomalyFindings);

        var findings = new List<Finding>(anomalyFindings);
        foreach (var err in now.ProbeErrors)
            findings.Add(new Finding("probe", err, Severity.Info));

        // ---------------------------------------------------------------- facts
        var espNow = now.EspFiles.ToDictionary(f => f.Path, f => f, StringComparer.Ordinal);
        var espBase = baseline.EspFiles.ToDictionary(f => f.Path, f => f, StringComparer.Ordinal);

        var espAdded = espNow.Keys.Except(espBase.Keys).Order().ToList();
        var espRemoved = espBase.Keys.Except(espNow.Keys).Order().ToList();
        var espModified = espNow.Keys.Intersect(espBase.Keys)
            .Where(p => !Same(espNow[p].Sha256, espBase[p].Sha256)).Order().ToList();

        var bcdChanged = now.Bcd is not null && baseline.Bcd is not null && !Same(now.Bcd.RawStoreSha256, baseline.Bcd.RawStoreSha256);
        var gptChanged = now.Gpt is not null && baseline.Gpt is not null && !Same(now.Gpt.LayoutSha256, baseline.Gpt.LayoutSha256);
        var winreChanged = WinReChanged(baseline.WinRe, now.WinRe);

        var bootFilesChanged = espModified.Count > 0 || espRemoved.Count > 0 || bcdChanged;
        var criticalDiskDrift = espAdded.Count > 0 || espRemoved.Count > 0 || espModified.Count > 0 || gptChanged || winreChanged;

        var driftedPcrs = new List<int>();
        var pcrDrift = false;
        if (now.Pcrs is not null)
        {
            driftedPcrs.AddRange(PcrBank.Diff(baseline.Pcrs, now.Pcrs));
            pcrDrift = driftedPcrs.Count > 0;
        }

        var secureBootOff = now.Uefi?.SecureBoot == false;
        var setupMode = now.Uefi?.SetupMode == true;
        var dbChanged = now.Uefi is not null && baseline.Uefi is not null &&
                        !now.Uefi.DbCertThumbprints.SequenceEqual(baseline.Uefi.DbCertThumbprints);
        var dbxChanged = now.Uefi is not null && baseline.Uefi is not null &&
                         !Same(now.Uefi.DbxBlobSha256, baseline.Uefi.DbxBlobSha256);
        var policyExplainsDrift = dbChanged || dbxChanged;

        // ---------------------------------------------------------------- since-boot comparison (1)
        var sinceBootHits = 0;
        foreach (var measured in now.BootMeasuredFiles)
        {
            if (!espNow.TryGetValue(measured.Path, out var file))
            {
                findings.Add(new Finding("boot-measured",
                    $"'{measured.Path}' was measured at boot (PCR{measured.PcrIndex}) but is not in the ESP snapshot. " +
                    "This can be a recovery/WinRE boot or a file removed after boot.",
                    Severity.Info));
                continue;
            }
            if (!Same(file.Sha256, measured.Sha256))
            {
                sinceBootHits++;
                findings.Add(new Finding("boot-measured",
                    $"'{measured.Path}' was measured at boot as {Short(measured.Sha256)} but now hashes to {Short(file.Sha256)} " +
                    "- it changed AFTER this machine booted. Something wrote to the boot chain in this session.",
                    Severity.Critical));
            }
        }
        if (now.TpmAvailable && now.BootMeasuredFiles.Count == 0)
            findings.Add(new Finding("boot-measured",
                "TPM is available but no boot-file measurements were recovered from the TCG event log; " +
                "the since-boot comparison could not run.", Severity.Warning));

        // ---------------------------------------------------------------- policy findings (Secure Boot)
        if (secureBootOff)
            findings.Add(new Finding("secureboot",
                "Secure Boot is OFF. Baseline recorded it differently - red alert. " +
                "FIX: reboot into firmware setup (F2/Del at POST) and set Secure Boot to Enabled; if you dual-boot Linux, " +
                "enroll your distro's shim key instead of leaving Secure Boot off.", Severity.Critical));
        if (setupMode)
            findings.Add(new Finding("secureboot",
                "Firmware is in Setup Mode - the Secure Boot databases can now be modified by anyone with admin rights. " +
                "FIX: in firmware setup, use 'Restore Factory Keys' / 'Install Default Keys' to return to User Mode, then verify.", Severity.Critical));
        if (dbChanged)
            findings.Add(new Finding("policy",
                "The db certificate list changed since baseline. Attackers enroll their own CAs into db; " +
                "legitimate db updates also happen through Windows updates. Verify before rebasing.", Severity.Warning));
        if (dbxChanged)
            findings.Add(new Finding("policy",
                $"dbx digest changed ({Short(baseline.Uefi?.DbxBlobSha256)} -> {Short(now.Uefi?.DbxBlobSha256)}). " +
                "Usually a Windows Secure Boot revocation update (KB5025885 lineage) - verify before rebasing.", Severity.Info));

        // ---------------------------------------------------------------- PCR drift findings (2)
        foreach (var pcr in driftedPcrs)
        {
            var what = pcr switch
            {
                0 => "firmware code measured differently (BIOS/UEFI update, or SPI-flash modification - LoJax/MoonBounce territory)",
                1 => "firmware/platform configuration changed",
                2 or 3 => "option ROM measured differently (add-in card firmware or its config)",
                4 => "the boot manager measured differently",
                5 => "boot manager configuration (BCD/GPT) measured differently",
                6 => "SMM/resume path measured differently",
                7 => "Secure Boot policy measured differently (consistent with db/dbx changes)",
                _ => "PCR drifted",
            };
            findings.Add(new Finding("pcr", $"PCR{pcr}: {what}.", Severity.Info));
        }

        // ---------------------------------------------------------------- on-disk drift findings (3)
        foreach (var path in espAdded)
            findings.Add(new Finding("esp",
                $"Unknown file added to the ESP: '{path}' ({espNow[path].Size} bytes). The ESP is a classic stash spot.",
                Severity.Critical));
        foreach (var path in espRemoved)
            findings.Add(new Finding("esp", $"ESP file from baseline is gone: '{path}'.", Severity.Critical));
        foreach (var path in espModified)
            findings.Add(new Finding("esp",
                pcrDrift
                    ? $"ESP file changed and the boot chain executed it: '{path}' ({Short(espBase[path].Sha256)} -> {Short(espNow[path].Sha256)}). " +
                      "Consistent with a Windows update - rebase if you recognize the change."
                    : $"ESP file changed without any boot-chain change: '{path}' ({Short(espBase[path].Sha256)} -> {Short(espNow[path].Sha256)}). " +
                      "A payload was stored but has not executed.",
                Severity.Warning));
        if (bcdChanged)
            findings.Add(new Finding("bcd",
                "The BCD store hash changed since baseline. Review `bcdedit /enum all` for unfamiliar entries or altered boot paths.", Severity.Warning));
        if (winreChanged)
            findings.Add(new Finding("winre",
                WinReDetail(baseline.WinRe, now.WinRe) + " WinRE runs with SYSTEM privileges in an offline environment - a classic implant spot.", Severity.Critical));
        if (gptChanged)
        {
            findings.Add(new Finding("gpt", "Partition layout changed since baseline (MSR/hidden-partition changes are a known hiding place).", Severity.Critical));
            foreach (var d in PartitionDiff(baseline.Gpt!, now.Gpt!))
                findings.Add(new Finding("gpt", d, Severity.Warning));
        }

        if (now.DeviceGuard is not null && baseline.DeviceGuard is not null &&
            baseline.DeviceGuard.VbsStatus == 2 && now.DeviceGuard.VbsStatus != 2)
            findings.Add(new Finding("vbs",
                "Virtualization-Based Security was running at baseline and is no longer running now. " +
                "FIX: Windows Security -> Device security -> Core isolation -> turn Memory Integrity on (or set " +
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity Enabled=1) and reboot.", Severity.Warning));

        // Servicing-level drift: free correlation evidence for boot-file changes.
        var ubrChanged = now.Ubr is int nowUbr && nowUbr != 0 && baseline.Ubr != 0 && nowUbr != baseline.Ubr;
        if (ubrChanged)
            findings.Add(new Finding("servicing",
                $"Windows servicing level changed since baseline (build revision {baseline.Ubr} -> {now.Ubr}).", Severity.Info));

        if (now.BitLockerEventCountSinceBoot > 0)
            findings.Add(new Finding("bitlocker",
                $"{now.BitLockerEventCountSinceBoot} BitLocker event(s) since boot. A recovery-mode boot means the sealed key rejected the " +
                "boot chain - that rejection is a tamper signal. Review Microsoft-Windows-BitLocker/Operational.", Severity.Info));

        // ---------------------------------------------------------------- decision
        // 1) Highest fidelity signal: files changed after being measured this session.
        if (sinceBootHits > 0)
            return new Verdict(VerdictKind.TamperedSinceBoot, Severity.Critical,
                $"TAMPERED SINCE BOOT: {sinceBootHits} boot-measured file(s) no longer match their measurements.", findings);

        // 1.5) Baseline trust anchors: signature, history chain, creation-time anchor.
        if (integrity is not null)
        {
            if (integrity.SignaturePresent && !integrity.SignatureValid)
                return new Verdict(VerdictKind.BaselineTampered, Severity.Critical,
                    "Baseline signature does not verify - baseline.json was rewritten or re-signed outside a conscious rebase.", findings);
            if (!integrity.ChainValid)
                return new Verdict(VerdictKind.BaselineTampered, Severity.Critical,
                    $"The verdict history trail was edited or truncated (first break at entry {integrity.ChainBreakIndex}).", findings);
            if (!integrity.GenesisMatchesBaseline)
                return new Verdict(VerdictKind.BaselineTampered, Severity.Critical,
                    "The baseline digest no longer matches the digest recorded when it was created - the baseline file was replaced.", findings);

            if (integrity.SignaturePresent && integrity.SignatureValid)
                findings.Add(new Finding("integrity", $"Baseline signature verified (key fingerprint {Short(integrity.KeyFingerprint)}).", Severity.Info));
            else
                findings.Add(new Finding("integrity",
                    "Baseline is unsigned (no TPM key at creation). Rebase on a machine with TPM to get signature anchoring.", Severity.Info));
        }

        // 2) Secure Boot regression.
        if (secureBootOff || setupMode)
            return new Verdict(VerdictKind.PolicyRegression, Severity.Critical,
                "Secure Boot policy regression detected.", findings);

        // 3) TPM unavailable -> boot-time comparisons can't run; report disk-level drift if any, else inconclusive.
        //    In an explicit offline context (WinPE companion, --offline) a clean disk IS the result.
        if (!now.TpmAvailable || now.Pcrs is null)
        {
            if (now.OfflineContext)
            {
                findings.Add(new Finding("offline",
                    "External verification context: boot-time TPM/TCG comparisons are unavailable outside the OS; " +
                    "disk-level comparisons ran fully.", Severity.Info));
                if (criticalDiskDrift || bootFilesChanged)
                    return new Verdict(VerdictKind.BaselineDrift, criticalDiskDrift ? Severity.Critical : Severity.Warning,
                        "External check: on-disk state drifted from baseline.", findings);
                if (criticalAnomaly)
                    return new Verdict(VerdictKind.AnomalyDetected, Severity.Critical,
                        "External check: disk matches baseline, but baseline-free anomaly patterns were detected.", findings);
                return new Verdict(VerdictKind.Clean, Severity.Info,
                    "External check passed: ESP, BCD, WinRE, partitions, and Secure Boot policy all match baseline.", findings);
            }
            return criticalDiskDrift
                ? new Verdict(VerdictKind.BaselineDrift, Severity.Critical,
                    "TPM evidence unavailable, but critical on-disk drift was found.", findings)
                : new Verdict(VerdictKind.Inconclusive, Severity.Warning,
                    "TPM evidence unavailable - boot-time tamper checks could not run on this machine.", findings);
        }

        // 4) PCR drift.
        if (pcrDrift)
        {
            var chainPcrDrift = driftedPcrs.Any(p => p is 4 or 5);
            if (chainPcrDrift || bootFilesChanged)
            {
                // A modified-but-executed boot file is the update shape (Warning); added/
                // removed files, WinRE, or partition changes still raise Critical.
                var destructiveDrift = espAdded.Count > 0 || espRemoved.Count > 0 || gptChanged || winreChanged;
                var severity = destructiveDrift ? Severity.Critical : Severity.Warning;
                return new Verdict(VerdictKind.BootChainChanged, severity,
                    $"The boot chain that executed differs from baseline, and the current files match this boot's measurements. " +
                    UpdateCorrelation(now),
                    findings);
            }
            var firmwarePcrs = driftedPcrs.Any(p => p is 0 or 1 or 2 or 3 or 6);
            if (firmwarePcrs && !policyExplainsDrift)
                return new Verdict(VerdictKind.FirmwareChanged, Severity.Critical,
                    "Firmware/option-ROM measurements changed while boot files are untouched. Unexplained firmware drift is the " +
                    "signature of a firmware-resident implant (LoJax, MoonBounce, CosmicStrand).", findings);
            return new Verdict(VerdictKind.BootChainChanged,
                policyExplainsDrift ? Severity.Info : Severity.Warning,
                "PCR drift explained by Secure Boot policy changes.", findings);
        }

        // 5) Stored drift without execution.
        if (criticalDiskDrift)
            return new Verdict(VerdictKind.BaselineDrift, Severity.Critical,
                "Critical on-disk drift from baseline (ESP/WinRE/partitions), with no boot-chain change.", findings);
        if (bootFilesChanged)
            return new Verdict(VerdictKind.BaselineDrift, Severity.Warning,
                "Boot-related files drifted from baseline without executing changes.", findings);

        // 6) Policy-only change.
        if (policyExplainsDrift)
            return new Verdict(VerdictKind.PolicyChanged, Severity.Warning,
                $"Secure Boot policy changed since baseline. {UpdateCorrelation(now)}", findings);

        // 7) Baseline checks pass, but pattern-based anomalies exist (they are already in findings).
        if (criticalAnomaly)
            return new Verdict(VerdictKind.AnomalyDetected, Severity.Critical,
                "Baseline comparisons pass, but baseline-free anomaly patterns were detected.", findings);

        return new Verdict(VerdictKind.Clean, Severity.Info,
            "Boot chain matches baseline; ESP files match their boot-time measurements.", findings);
    }

    /// <summary>
    /// Windows Update correlation: a boot-file change right after known updates is the
    /// boring shape; the same change with no servicing activity is the interesting one.
    /// </summary>
    private static string UpdateCorrelation(EvidenceBundle now)
    {
        var kbs = now.RecentUpdates;
        if (now.Ubr is int ubr && ubr != 0)
            return $"Servicing context: build revision {ubr}, {(kbs.Count > 0 ? $"updates {string.Join(", ", kbs.Take(5))}" : "no KB updates in the last 14 days")}. " +
                   "If you recognize these updates, rebase; otherwise treat the change as unexplained.";
        return kbs.Count > 0
            ? $"Recent Windows updates found: {string.Join(", ", kbs.Take(5))}. If these match, rebase; otherwise treat the change as unexplained."
            : "No Windows updates found in the last 14 days - this change is UNEXPLAINED.";
    }

    private static bool Same(string? a, string? b) =>
        string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static string Short(string? hash) =>
        string.IsNullOrEmpty(hash) ? "(none)" : hash.Length <= 16 ? hash : hash[..16] + "...";

    private static bool WinReChanged(WinReAudit? b, WinReAudit? n)
    {
        if (b is null || n is null) return false;
        if (!string.Equals(b.Status, n.Status, StringComparison.OrdinalIgnoreCase) &&
            n.Status.Equals("Disabled", StringComparison.OrdinalIgnoreCase)) return true;
        return n.ImageSha256 is not null && b.ImageSha256 is not null && !Same(b.ImageSha256, n.ImageSha256);
    }

    private static string WinReDetail(WinReAudit? b, WinReAudit? n)
    {
        if (b is null || n is null) return "WinRE state changed.";
        if (n.Status.Equals("Disabled", StringComparison.OrdinalIgnoreCase) && b.Status.Equals("Enabled", StringComparison.OrdinalIgnoreCase))
            return "WinRE was disabled since baseline (disabling WinRE is a common anti-forensics move). FIX: `reagentc /enable`.";
        return $"winre.wim changed ({Short(b.ImageSha256)} -> {Short(n.ImageSha256)}).";
    }

    private static IReadOnlyList<string> PartitionDiff(GptLayout b, GptLayout n)
    {
        var lines = new List<string>();
        foreach (var (old, cur) in b.Partitions.Zip(n.Partitions))
        {
            if (!Same(old.TypeGuid, cur.TypeGuid) || old.FirstLba != cur.FirstLba || old.LastLba != cur.LastLba || old.Name != cur.Name)
                lines.Add($"Partition {old.Index}: {old.TypeGuid} ({old.Name}) LBA {old.FirstLba}-{old.LastLba} " +
                          $"-> {cur.TypeGuid} ({cur.Name}) LBA {cur.FirstLba}-{cur.LastLba}");
        }
        if (n.Partitions.Count != b.Partitions.Count)
            lines.Add($"Partition count changed: {b.Partitions.Count} -> {n.Partitions.Count}");
        return lines;
    }
}
