using System.Text.Json;
using BootSeal.Core;
using BootSeal.Platform;
using BootSeal.Tpm;
using Microsoft.Win32;

namespace BootSeal.Cli;

/// <summary>
/// Exit codes (so scheduled tasks / AutoCommand can react):
///   0 clean (or no baseline yet)   1 needs review   2 tamper suspected   3 error
/// </summary>
public static class Program
{
    private const string ToolVersion = "BootSeal 2026.11.17.5";

    public static int Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        string command = args.Length > 0 ? args[0].ToLowerInvariant() : "verify";
        try
        {
            return command switch
            {
                "baseline" => RunBaseline(args),
                "verify" => RunVerify(args),
                "scan" => RunScan(args),
                "install" => RunInstall(),
                "uninstall" => RunUninstall(),
                "alert" => RunAlert(),
                "report" => RunReport(args),
                "dbx-check" => RunDbxCheck(),
                "status" => RunStatus(),
                "attest" => RunAttest(args),
                "allowlist" => RunAllowList(args),
                "--help" or "-h" or "help" => Help(),
                _ => Unknown(command),
            };
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.Error.WriteLine($"error: {ex.Message}");
            Console.ResetColor();
            return 3;
        }
    }

    // ---------------------------------------------------------------- baseline

    private static int RunBaseline(string[] args)
    {
        bool force = args.Contains("--force");
        string reason = ReadOption(args, "--reason") ?? "initial baseline";

        var store = new JsonBaselineStore();
        var existing = store.Load();
        if (existing is not null && !force)
        {
            Console.WriteLine($"A baseline already exists (created {existing.CreatedUtc:u}, reason: \"{existing.Reason}\").");
            Console.WriteLine("Re-baselining without acknowledging it erases the reference point.");
            Console.WriteLine("Verify first (`BootSeal verify`), then re-run with --force --reason \"why\".");
            return 1;
        }

        Console.WriteLine("Capturing boot evidence and building the baseline...");
        var signer = TpmBaselineSigner.TryCreate();
        var bundle = CaptureBundle();
        var manifest = new BaselineManifest(
            SchemaVersion: 1,
            CreatedUtc: bundle.CapturedUtc,
            CreatedByTool: ToolVersion,
            Reason: reason,
            BootKey: bundle.BootKey,
            Pcrs: bundle.Pcrs ?? throw new InvalidOperationException("No TPM evidence available - cannot create a PCR baseline on this machine."),
            EspFiles: bundle.EspFiles,
            Bcd: bundle.Bcd,
            WinRe: bundle.WinRe,
            Gpt: bundle.Gpt,
            Uefi: bundle.Uefi,
            DeviceGuard: bundle.DeviceGuard,
            SigningKeyFingerprint: signer?.Fingerprint,
            Ubr: bundle.Ubr ?? 0);

        // Guarded adoption: a baseline recorded on an already-compromised machine blesses the
        // compromise. Make the user consciously accept what is being trusted - unless they
        // passed --yes, or the run is non-interactive (scheduled/service contexts).
        var preCheck = AnomalyRules.ScanAll(bundle, AllowListFile.Load(store.StoreDirectory));
        if (!args.Contains("--yes"))
        {
            Console.WriteLine();
            Console.WriteLine("About to trust this machine's CURRENT boot state:");
            Console.WriteLine($"  Secure Boot:   {Format(manifest.Uefi?.SecureBoot)}   Setup Mode: {Format(manifest.Uefi?.SetupMode)}");
            Console.WriteLine($"  VBS:           {(manifest.DeviceGuard?.VbsStatus == 2 ? "running" : manifest.DeviceGuard?.VbsStatus.ToString() ?? "n/a")}");
            Console.WriteLine($"  ESP files:     {manifest.EspFiles.Count}");
            Console.WriteLine($"  WinRE:         {manifest.WinRe?.Status ?? "n/a"}   dbx sigs: {manifest.Uefi?.DbxCount.ToString() ?? "n/a"}");
            foreach (var f in preCheck.Where(f => f.Severity >= Severity.Warning))
                Console.WriteLine($"  anomaly:       [{f.Severity.ToString().ToLowerInvariant()}] {f.Detail}");

            if (Console.IsInputRedirected)
            {
                Console.Error.WriteLine("Non-interactive session: pass --yes to accept the current state explicitly.");
                return 1;
            }
            Console.Write("Confirm this machine is healthy and should be trusted - type TRUST (or --yes to skip): ");
            var answer = Console.ReadLine();
            if (answer is null || !answer.Trim().Equals("TRUST", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("Baseline not created.");
                return 1;
            }
        }

        store.Save(manifest, signer);
        string digest = store.CurrentBaselineDigest;

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"Baseline saved to {store.Location}");
        Console.ResetColor();
        Console.WriteLine($"  ESP files:      {manifest.EspFiles.Count}");
        Console.WriteLine($"  Partitions:     {manifest.Gpt?.Partitions.Count.ToString() ?? "n/a"}");
        Console.WriteLine($"  Secure Boot:    {Format(manifest.Uefi?.SecureBoot)}  Setup Mode: {Format(manifest.Uefi?.SetupMode)}");
        Console.WriteLine($"  VBS:            {(manifest.DeviceGuard?.VbsStatus == 2 ? "running" : manifest.DeviceGuard?.VbsStatus.ToString() ?? "n/a")}");
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"Baseline digest: {digest}");
        Console.WriteLine($"Key fingerprint: {signer?.Fingerprint ?? "(unsigned - TPM key unavailable; rebase on TPM hardware for signing)"}");
        Console.ResetColor();
        Console.WriteLine("Record BOTH lines somewhere off-machine (password manager, printed paper). " +
                          "If either ever changes without you running --force, your baseline was rewritten - " +
                          "verify with `BootSeal attest` and your offline copy.");
        if (bundle.ProbeErrors.Count > 0)
            PrintProbeErrors(bundle);
        return 0;
    }

    // ---------------------------------------------------------------- verify

    private static int RunVerify(string[] args)
    {
        var store = new JsonBaselineStore(ReadOption(args, "--store"));
        var baseline = store.Load(out var integrity);
        if (store.LastError is not null)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine(store.LastError);
            Console.ResetColor();
        }

        var offline = args.Contains("--offline");
        if (!offline && OfflineContext.IsWinPe())
            Console.WriteLine("(WinPE detected - add --offline for a clean external-verification verdict)");

        var bundle = CaptureBundle(offlineContext: offline);
        var verdict = VerdictEngine.Evaluate(baseline, bundle, integrity, AllowListFile.Load(store.StoreDirectory));

        PrintVerdict(verdict, bundle);
        if (baseline is not null)
            store.AppendHistory(verdict, bundle.BootKey, store.CurrentBaselineDigest, store.KeyFingerprint);

        if (verdict.Severity == Severity.Critical)
            Alerts.Raise($"{verdict.Kind}: {verdict.Summary}");

        // Out-of-band anchor check: the user recorded the key fingerprint offline at
        // baseline time; a mismatch means the signing key (and possibly everything else)
        // was replaced - no local check can clear it, only the offline copy can.
        var expected = ReadOption(args, "--attest");
        if (expected is not null && baseline is not null)
        {
            if (integrity.KeyFingerprint is null || !integrity.KeyFingerprint.Equals(expected, StringComparison.OrdinalIgnoreCase))
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"!! OUT-OF-BAND MISMATCH: key fingerprint is {integrity.KeyFingerprint ?? "(none)"}, expected {expected}.");
                Console.ResetColor();
                return 2;
            }
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"Out-of-band fingerprint matches your recorded copy ({Short(expected)}).");
            Console.ResetColor();
        }

        return verdict.Severity switch
        {
            Severity.Critical => 2,
            Severity.Warning => 1,
            _ => 0,
        };
    }

    // ---------------------------------------------------------------- attest

    private static int RunAttest(string[] args)
    {
        var store = new JsonBaselineStore(ReadOption(args, "--store"));
        var baseline = store.Load(out var integrity);

        Console.WriteLine("Out-of-band attestation block - compare every line against your offline copy.");
        Console.WriteLine(new string('-', 72));
        Console.WriteLine($"Baseline digest:    {Present(store.CurrentBaselineDigest)}");
        Console.WriteLine($"  created:          {(baseline is null ? "(no baseline)" : $"{baseline.CreatedUtc:u} - {baseline.Reason}")}");
        Console.WriteLine($"  creation digest:  {Present(store.CreationBaselineDigest())}");
        Console.WriteLine($"  genesis matches:  {integrity.GenesisMatchesBaseline}");
        Console.WriteLine($"Key fingerprint:    {Present(integrity.KeyFingerprint)}");
        Console.WriteLine($"  signature:        {(integrity.SignaturePresent ? (integrity.SignatureValid ? "present and valid" : "PRESENT BUT INVALID") : "unsigned")}");
        var (chainValid, chainBreak, chainHead) = store.VerifyHistoryChain();
        Console.WriteLine($"History chain:      {(chainValid ? $"intact, head {Short(chainHead)}" : $"BROKEN at entry {chainBreak}")}");

        var tpm = new TpmEvidence();
        if (tpm.IsAvailable)
        {
            Console.WriteLine("TPM PCRs (current boot):");
            foreach (var (index, value) in tpm.ReadPcrs().Values.OrderBy(kv => kv.Key))
                Console.WriteLine($"  PCR{index}: {value}");
        }
        else
        {
            Console.WriteLine("TPM PCRs:           (unavailable in this session - run elevated)");
        }

        Console.WriteLine(new string('-', 72));
        Console.WriteLine("If any line differs from your offline copy, this machine's baseline trust is broken.");
        return integrity.SignaturePresent && !integrity.SignatureValid ? 2 : 0;
    }

    private static string Present(string? value) =>
        string.IsNullOrEmpty(value) ? "(none)" : value;

    private static string Short(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "(none)";
        return value.Length <= 16 ? value : value[..16] + "...";
    }

    // ---------------------------------------------------------------- scan

    private static int RunScan(string[] args)
    {
        ProcessUtil.RequireElevation("scan the boot partitions for anomaly patterns");
        var store = new JsonBaselineStore(ReadOption(args, "--store"));
        var allowList = AllowListFile.Load(store.StoreDirectory);

        Console.WriteLine("Capturing boot evidence for pattern scan...");
        var bundle = CaptureBundle();
        var findings = AnomalyRules.ScanAll(bundle, allowList);

        Console.WriteLine();
        Console.WriteLine($"ESP files: {bundle.EspFiles.Count}   PE inspections: {bundle.EspInspections.Count(i => i.Inspection.IsPe)}   " +
                          $"Partitions: {bundle.Gpt?.Partitions.Count.ToString() ?? "n/a"}   WinRE: {bundle.WinRe?.Status ?? "n/a"}");
        Console.WriteLine();

        if (findings.Count == 0)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("OK - no anomaly patterns detected on the boot partitions.");
            Console.ResetColor();
            return 0;
        }

        var critical = 0;
        foreach (var finding in findings.OrderByDescending(f => f.Severity))
        {
            if (finding.Severity == Severity.Critical) critical++;
            var prefix = finding.Severity switch
            {
                Severity.Critical => "!!",
                Severity.Warning => " ?",
                _ => "  ",
            };
            var color = finding.Severity switch
            {
                Severity.Critical => ConsoleColor.Red,
                Severity.Warning => ConsoleColor.Yellow,
                _ => ConsoleColor.Gray,
            };
            Console.ForegroundColor = color;
            Console.WriteLine($"{prefix} [{finding.Area}] {finding.Detail}");
            Console.ResetColor();
        }

        Console.WriteLine();
        Console.WriteLine($"{findings.Count} finding(s): {critical} critical, {findings.Count(f => f.Severity == Severity.Warning)} warning.");
        Console.WriteLine("These are baseline-free heuristics - they look for wrong-shaped things, not drift.");
        return critical > 0 ? 2 : 1;
    }

    // ---------------------------------------------------------------- install / uninstall / alert

    private static int RunInstall()
    {
        ProcessUtil.RequireElevation("register the BootSeal scheduled tasks");

        var self = Environment.ProcessPath
            ?? throw new InvalidOperationException("Cannot resolve this executable's path - install from the published BootSeal.exe.");

        Console.WriteLine("Registering scheduled tasks...");
        if (!ScheduledTasks.CreateBoth(self))
        {
            Console.Error.WriteLine("One or more tasks failed to register (see above). Nothing was auto-undone; use `uninstall` to clean up.");
            return 1;
        }

        var (gate, alert) = ScheduledTasks.QueryBoth();
        Console.WriteLine($"  {ScheduledTasks.GateTaskName}:       {(gate ? "registered - verify runs at every boot as SYSTEM" : "MISSING")}");
        Console.WriteLine($"  {ScheduledTasks.AlertTaskName}:  {(alert ? "registered - critical alerts surface at logon" : "MISSING")}");

        var store = new JsonBaselineStore();
        if (store.Load() is null)
            Console.WriteLine("No baseline yet - run `BootSeal baseline` once this machine is confirmed healthy.");
        return gate && alert ? 0 : 1;
    }

    private static int RunUninstall()
    {
        ProcessUtil.RequireElevation("remove the BootSeal scheduled tasks");
        ScheduledTasks.DeleteBoth();
        Console.WriteLine("Scheduled tasks removed. Baseline and history were left in place; delete " +
                          "them manually if you want a clean slate.");
        return 0;
    }

    private static int RunAlert() => Alerts.ShowPending();

    // ---------------------------------------------------------------- allowlist

    /// <summary>
    /// Declared trust for intentional configurations (dual-boot loaders, custom partition
    /// types). Only relaxes the "unknown folder"/"unknown GUID" rules - every other
    /// anomaly pattern (writable+executable sections, lookalikes, scripts, MSR inflation,
    /// gaps) stays on regardless of the allow-list.
    /// </summary>
    private static int RunAllowList(string[] args)
    {
        // list works anywhere; mutations need the store to be writable.
        var store = new JsonBaselineStore(ReadOption(args, "--store"));
        var sub = args.Length > 1 ? args[1].ToLowerInvariant() : "list";

        if (sub == "list")
        {
            var list = AllowListFile.Load(store.StoreDirectory);
            Console.WriteLine("EFI folders treated as known:");
            foreach (var f in list.EfiFolders) Console.WriteLine($"  \\EFI\\{f}\\");
            if (list.EfiFolders.Count == 0) Console.WriteLine("  (none)");
            Console.WriteLine("Partition type GUIDs treated as known:");
            foreach (var g in list.PartitionTypeGuids) Console.WriteLine($"  {g}");
            if (list.PartitionTypeGuids.Count == 0) Console.WriteLine("  (none)");
            Console.WriteLine();
            Console.WriteLine($"Source: {store.StoreDirectory}\\allowlist.json");
            return 0;
        }

        ProcessUtil.RequireElevation("modify the anomaly allow-list");

        if (sub == "clear")
        {
            AllowListFile.Save(store.StoreDirectory, BootAllowList.Empty);
            Console.WriteLine("Allow-list cleared.");
            return 0;
        }

        // add|remove folder <name>   |   add|remove guid <guid>
        if (args.Length < 4 || args[2] is not ("folder" or "guid"))
        {
            Console.WriteLine("Usage: BootSeal allowlist add|remove folder <name>");
            Console.WriteLine("       BootSeal allowlist add|remove guid <type-guid>");
            Console.WriteLine("       BootSeal allowlist list|clear");
            return 1;
        }
        var verb = sub;
        var kind = args[2];
        var value = args[3];

        var current = AllowListFile.Load(store.StoreDirectory);
        bool add = verb == "add";

        if (kind == "folder")
        {
            if (!value.All(char.IsAsciiLetterOrDigit) || value.Length is < 2 or > 32)
            {
                Console.Error.WriteLine($"'{value}' does not look like an EFI folder name (ASCII letters/digits, 2-32 chars).");
                return 1;
            }
            var folders = current.EfiFolders.ToList();
            if (add && !folders.Contains(value, StringComparer.OrdinalIgnoreCase)) folders.Add(value);
            if (!add) folders.RemoveAll(f => f.Equals(value, StringComparison.OrdinalIgnoreCase));
            AllowListFile.Save(store.StoreDirectory, new BootAllowList(folders, current.PartitionTypeGuids));
            Console.WriteLine($"{(add ? "Added" : "Removed")} \\EFI\\{value}\\ {(add ? "to" : "from")} the allow-list.");
        }
        else
        {
            if (!Guid.TryParseExact(value, "D", out _))
            {
                Console.Error.WriteLine($"'{value}' is not a GUID of the form 00000000-0000-0000-0000-000000000000.");
                return 1;
            }
            var guids = current.PartitionTypeGuids.ToList();
            if (add && !guids.Contains(value, StringComparer.OrdinalIgnoreCase)) guids.Add(value.ToLowerInvariant());
            if (!add) guids.RemoveAll(g => g.Equals(value, StringComparison.OrdinalIgnoreCase));
            AllowListFile.Save(store.StoreDirectory, new BootAllowList(current.EfiFolders, guids));
            Console.WriteLine($"{(add ? "Added" : "Removed")} partition GUID {value.ToLowerInvariant()} {(add ? "to" : "from")} the allow-list.");
        }

        Console.WriteLine("Note: the allow-list only relaxes 'unknown folder/GUID' patterns - structural anomalies stay on.");
        return 0;
    }

    // ---------------------------------------------------------------- report

    private static int RunReport(string[] args)
    {
        int last = 10;
        if (ReadOption(args, "--last") is { } raw && int.TryParse(raw, out var parsed)) last = parsed;

        var store = new JsonBaselineStore();
        var lines = store.ReadHistory(last);
        if (lines.Count == 0)
        {
            Console.WriteLine("No history yet - run `BootSeal verify`.");
            return 0;
        }
        Console.WriteLine($"Last {lines.Count} check(s):");
        foreach (var line in lines)
        {
            JsonBaselineStore.HistoryEntry? row;
            try
            {
                row = JsonSerializer.Deserialize<JsonBaselineStore.HistoryEntry>(line, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
            }
            catch
            {
                row = null;
            }
            if (row is null)
            {
                Console.WriteLine($"  (unreadable history line: {line[..Math.Min(80, line.Length)]})");
                continue;
            }
            var color = row.Severity switch
            {
                "Critical" => ConsoleColor.Red,
                "Warning" => ConsoleColor.Yellow,
                _ => ConsoleColor.Green,
            };
            Console.ForegroundColor = color;
            Console.WriteLine($"  {row.Utc:u}  {row.Kind,-20} {row.Summary}");
            Console.ResetColor();
        }
        return 0;
    }

    // ---------------------------------------------------------------- dbx-check

    private static int RunDbxCheck()
    {
        ProcessUtil.RequireElevation("read Secure Boot databases and the ESP");

        Console.WriteLine("Reading dbx (revocation database)...");
        var uefi = new UefiVarSource();
        var dbxRaw = uefi.ReadDbxRaw();
        if (dbxRaw is null)
        {
            Console.WriteLine("  No dbx present (Secure Boot is likely disabled or the firmware never received one).");
            return 1;
        }
        var dbx = EfiSignatureList.Parse(dbxRaw);
        Console.WriteLine($"  dbx: {dbx.TotalSignatures} signature(s), {dbx.Certificates.Count} certificate(s), " +
                          $"{dbx.Sha256Hashes.Count} sha256 hash(es).");
        foreach (var warning in dbx.Warnings.Take(5))
            Console.WriteLine($"  warning: {warning}");

        bool blackLotusRevoked = EfiSignatureList.ContainsHash(dbx, EfiSignatureList.BlackLotusVulnerableBootmgrSha256);
        Console.WriteLine(blackLotusRevoked
            ? "  Baton Drop / BlackLotus bootloader (KB5025885): REVOKED in dbx."
            : "  Baton Drop / BlackLotus bootloader (KB5025885): NOT revoked - a vulnerable bootmgr could still boot.");

        Console.WriteLine("Hashing the active bootloader on the ESP...");
        var esp = new EspSource().Snapshot();
        string? relative = esp.Select(f => f.Path)
            .FirstOrDefault(p => p is "efi\\microsoft\\boot\\bootmgfw.efi" or "efi\\boot\\bootx64.efi");
        if (relative is null)
        {
            Console.WriteLine("  No Windows bootloader found on the ESP (no efi\\microsoft\\boot\\bootmgfw.efi nor efi\\boot\\bootx64.efi).");
            return 1;
        }
        var letter = VolumeMount.AcquireLetter();
        VolumeMount.MountEfi(letter);
        string peHash;
        try
        {
            // ESP is FAT32: case-insensitive, so the normalized relative path addresses it directly.
            peHash = PeImageHash.ComputeSha256($@"{letter}:\{relative}");
        }
        finally
        {
            try { VolumeMount.Unmount(letter); } catch { /* best-effort */ }
        }
        Console.WriteLine($"  Current bootmgr PE image hash: {peHash}");

        if (EfiSignatureList.ContainsHash(dbx, peHash))
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("  DANGER: the currently installed bootloader's hash IS in dbx. Do NOT apply further dbx");
            Console.ResetColor();
            Console.WriteLine("  updates before restoring the bootloader - the next revocation can brick boot.");
            return 2;
        }
        Console.WriteLine("  Brick-safety OK: current bootloader is not itself revoked.");

        // KB5025885 enforcement picture: revocation is only one phase. The policy file,
        // the servicing bitmask, and HVCI running complete the "BlackLotus-proof" state.
        Console.WriteLine();
        Console.WriteLine("KB5025885 (BlackLotus) enforcement status:");
        var skuPolicyPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"SecureBoot\SKUSiPolicy.p7b");
        var skuPresent = File.Exists(skuPolicyPath);
        Console.WriteLine($"  SKUSiPolicy.p7b:   {(skuPresent ? "present" : "MISSING - secure-launch policy not staged")}");
        var available = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecureBoot", "AvailableUpdates", null);
        Console.WriteLine($"  AvailableUpdates:  {(available is int value ? $"0x{value:X} (compare against the KB5025885 phase table)" : "(unreadable)")}");
        var guard = new DeviceGuardSource().Capture();
        Console.WriteLine($"  HVCI:              {(guard is null ? "unknown" : guard.VbsStatus == 2 ? "running" : "NOT running")}");

        if (blackLotusRevoked && skuPresent && guard is { VbsStatus: 2 })
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  => Revocation present, policy staged, HVCI running: BlackLotus-hardened.");
            Console.ResetColor();
            return 0;
        }
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("  => Not fully BlackLotus-hardened yet (see lines above; apply the KB5025885 phases).");
        Console.ResetColor();
        return 1;
    }

    // ---------------------------------------------------------------- status

    private static int RunStatus()
    {
        Console.WriteLine($"Elevated:        {ProcessUtil.IsElevated}");
        Console.WriteLine($"Boot key:        {new EventLogBootAnchor().CurrentBootKey()}");

        var tpm = new TpmEvidence();
        Console.WriteLine($"TPM 2.0 (TBS):   {tpm.IsAvailable}");
        if (tpm.IsAvailable)
        {
            var pcrs = tpm.ReadPcrs();
            foreach (var (index, value) in pcrs.Values.OrderBy(kv => kv.Key))
                Console.WriteLine($"  PCR{index}: {value}");
        }

        if (ProcessUtil.IsElevated)
        {
            var uefi = new UefiVarSource().Capture();
            if (uefi is not null)
            {
                Console.WriteLine($"Secure Boot:     {Format(uefi.SecureBoot)}   Setup Mode: {Format(uefi.SetupMode)}");
                Console.WriteLine($"db certs:        {uefi.DbCertThumbprints.Count}   dbx signatures: {uefi.DbxCount}");
            }
            var guard = new DeviceGuardSource().Capture();
            if (guard is not null)
                Console.WriteLine($"VBS:             {guard.VbsStatus switch { 2 => "running", 1 => "configured, not running", _ => "off" }}" +
                                  (guard.RunningServices.Count > 0 ? $" ({string.Join(", ", guard.RunningServices)})" : ""));
            Console.WriteLine($"BitLocker events since boot: {new BitLockerProbe().CountEventsSinceBoot()}");
        }
        else
        {
            Console.WriteLine("(run elevated for Secure Boot / VBS / BitLocker / ESP status)");
        }

        var store = new JsonBaselineStore();
        var baseline = store.Load();
        Console.WriteLine($"Baseline:        {(baseline is null ? "none - run `BootSeal baseline`" : $"created {baseline.CreatedUtc:u}, digest {store.CurrentBaselineDigest[..16]}...")}");
        var (gate, alertTask) = ScheduledTasks.QueryBoth();
        Console.WriteLine($"Installed:       {(gate ? "gate task on" : "gate task off")}, {(alertTask ? "alert task on" : "alert task off")} - `install` to register");
        return 0;
    }

    // ---------------------------------------------------------------- plumbing

    private static EvidenceBundle CaptureBundle(bool offlineContext = false)
    {
        return EvidenceCapturer.Capture(
            new EventLogBootAnchor(),
            new TpmEvidence(),
            new EspSource(),
            bcd: new BcdSource(),
            winre: new WinReSource(),
            gpt: new GptSource(),
            uefi: new UefiVarSource(),
            deviceGuard: new DeviceGuardSource(),
            bitLocker: new BitLockerProbe(),
            servicing: new ServicingProbe(),
            offlineContext: offlineContext);
    }

    private static void PrintVerdict(Verdict verdict, EvidenceBundle bundle)
    {
        (ConsoleColor color, string mark) = verdict.Severity switch
        {
            Severity.Critical => (ConsoleColor.Red, "!!"),
            Severity.Warning => (ConsoleColor.Yellow, " ?"),
            _ => (ConsoleColor.Green, "OK"),
        };
        Console.ForegroundColor = color;
        Console.WriteLine($"{mark} [{verdict.Kind}] {verdict.Summary}");
        Console.ResetColor();

        foreach (var finding in verdict.Findings)
        {
            var prefix = finding.Severity switch
            {
                Severity.Critical => "  !! ",
                Severity.Warning => "   ? ",
                _ => "     ",
            };
            Console.WriteLine($"{prefix}[{finding.Area}] {finding.Detail}");
        }
        if (bundle.ProbeErrors.Count > 0)
            PrintProbeErrors(bundle);
    }

    private static void PrintProbeErrors(EvidenceBundle bundle)
    {
        Console.ForegroundColor = ConsoleColor.DarkYellow;
        Console.WriteLine("  probes that could not run:");
        foreach (var err in bundle.ProbeErrors)
            Console.WriteLine($"     - {err}");
        Console.ResetColor();
    }

    private static string Format(bool? value) => value switch
    {
        true => "on",
        false => "OFF",
        null => "n/a",
    };

    private static string? ReadOption(string[] args, string name)
    {
        int index = Array.IndexOf(args, name);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }

    private static int Help()
    {
        Console.WriteLine("""
            BootSeal - TPM-anchored boot-chain and partition tamper detection for Windows

              BootSeal install                            register boot-time gate + logon alert as scheduled tasks
              BootSeal baseline [--yes] [--force --reason] create (or consciously replace) the trusted reference
              BootSeal verify                             check partitions against the baseline and this boot's measurements
              BootSeal scan                               baseline-free anomaly patterns on the boot partitions
              BootSeal allowlist list|add|remove|clear    declare trust for intentional dual-boot loaders / partition GUIDs
              BootSeal attest                             print the out-of-band attestation block (digest, key fingerprint, PCRs)
              BootSeal verify --attest <fingerprint>      fail hard when the signing key differs from your offline copy
              BootSeal verify --offline --store <dir>     external verification from WinPE (disk-level checks only)
              BootSeal report [--last N]                  show recent verdict history
              BootSeal dbx-check                          Secure Boot revocation status + bootloader brick-safety
              BootSeal status                             quick state: TPM, PCRs, Secure Boot, VBS, baseline, installation
              BootSeal uninstall                          remove the scheduled tasks
              BootSeal alert                              show any unacknowledged critical alert (logon task runs this)

            Exit codes: 0 clean, 1 needs review, 2 tamper suspected, 3 error.
            All commands that touch the ESP, the TPM, or the partition table need an elevated terminal.
            """);
        return 0;
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"Unknown command '{command}'. Try `BootSeal help`.");
        return 3;
    }
}
