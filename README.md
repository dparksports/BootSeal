<div align="center">

# BootSeal

**TPM-anchored boot-chain and partition tamper detection for Windows.**

*Is my boot chain still the one that booted? Did anything write to the EFI System Partition since this machine started?*

</div>

---

A fresh Windows install creates several partitions: the **EFI System Partition (ESP)** that holds the bootloader, a hidden **Microsoft Reserved (MSR)** partition, the main Windows volume, and a **WinRE recovery** partition. Code on those partitions runs *before* Windows does - which means any antivirus inside Windows is blind to what lives there. A bootkit planted on the ESP, an implant in WinRE, or a payload stashed in the MSR never shows up in a normal scan.

BootSeal closes that gap. It anchors boot evidence in hardware (the TPM), then checks on every boot:

1. **Since-boot check** - are the ESP files still byte-identical to what the boot chain *measured* when it ran? Anything rewritten after boot (an admin-equivalent implant writing to the ESP in this session) fails this check.
2. **Cross-boot check** - do the TPM's PCR registers 0-7 still match the trusted baseline? A different bootloader, BCD, firmware, or Secure Boot policy moved these hardware-extended registers.
3. **Reference check** - does everything on disk (ESP contents, BCD store, winre.wim, GPT partition layout, Secure Boot db/dbx) still match the baseline? Catches payloads *stored* but not yet executed, MSR-size games, and WinRE implants.

## The verdicts

| Verdict | Meaning | Severity |
|---|---|---|
| `Clean` | Boot chain matches baseline; ESP files match their boot-time measurements | ok |
| `TamperedSinceBoot` | Boot-measured files changed *after* this machine booted | **critical** |
| `BootChainChanged` | A different boot chain executed; current files match what booted - the shape of a Windows update | review |
| `FirmwareChanged` | Firmware PCRs moved while boot files are untouched - the LoJax/MoonBounce signature | **critical** |
| `BaselineDrift` | ESP/WinRE/partitions drifted from baseline with no boot-chain change (a stored payload) | review → critical |
| `PolicyChanged` | Secure Boot db/dbx changed - usually a Windows revocation update | review |
| `PolicyRegression` | Secure Boot turned off or firmware entered Setup Mode | **critical** |
| `AnomalyDetected` | Baseline-free anomaly pattern (see scanning section) | review → **critical** |
| `Inconclusive` | No TPM evidence available this session | review |

## Using it

Requires: Windows 10/11, UEFI + GPT, TPM 2.0, an elevated terminal.

```text
BootSeal install                     # register the boot-time gate + logon alert as scheduled tasks
BootSeal baseline [--yes]            # once, on a machine you trust - creates the reference (guided)
BootSeal verify                      # any time; the installed gate runs it at every boot
BootSeal scan                        # baseline-free anomaly patterns on the boot partitions
BootSeal report --last 20            # verdict history
BootSeal dbx-check                   # Secure Boot revocation status + bootloader brick-safety
BootSeal status                      # TPM, PCRs, Secure Boot, VBS, baseline, installation state
BootSeal uninstall                   # remove the scheduled tasks
```

Exit codes for automation: `0` clean, `1` needs review, `2` tamper suspected, `3` error.

`install` registers two scheduled tasks: **BootSeal** (ONSTART, SYSTEM) runs `verify` right after boot - before the user launches anything - and **BootSeal Alert** (ONLOGON, your user) surfaces a desktop dialog for any unacknowledged critical verdict (the gate itself has no desktop session; criticals also land in the Application event log).

`baseline` is guarded: it shows exactly what it is about to trust (Secure Boot state, VBS, ESP file count, dbx signatures, any anomaly warnings) and asks you to type `TRUST` - or pass `--yes` explicitly in automation. Blessing an already-compromised machine is the one mistake this tool cannot recover from.

## Anomaly scanning (works before any baseline exists)

`verify` and `scan` both run baseline-free heuristics over the boot partitions - patterns that look wrong on *any* machine:

- **ESP inventory** - unknown `\EFI\` folders, homoglyph paths (Cyrillic `о` in "microsoft"), typosquat names (`botmgfw.efi`), scripts/autorun where nothing should execute, multi-MB stash files
- **PE structure** - writable**+**executable sections in boot binaries (no legitimate Windows boot component has them), unsigned PEs inside `\EFI\Microsoft\`
- **GPT geometry** - inflated MSR (stock is 16 MB; bigger is a known payload stash), unallocated gaps between partitions, unknown partition type GUIDs, duplicate ESPs
- **WinRE plausibility** - a tiny `winre.wim` (stock: hundreds of MB) is a replaced image
- **BCD semantics** (best-effort, keys are localized) - `testsigning`/`nointegritychecks` load options, hypervisor launch off, recovery disabled

## What it checks, in detail

- **ESP contents** - every file, SHA-256, mounted and unmounted cleanly each run
- **TCG event log** - parsed from the live TPM (TBS); per-file digests the firmware and bootmgr measured into PCRs 4/5
- **TPM PCRs 0-7** - read via `Tbsip_Submit_Commands` (TPM2_PCR_Read, SHA-256)
- **BCD store** - byte-level hash via `bcdedit /export` plus a readable entry dump
- **WinRE** - enabled state, `winre.wim` location and hash (including the hidden recovery partition)
- **GPT layout** - parsed straight off the boot disk: partition types, sizes, MSR size changes
- **Secure Boot variables** - `SecureBoot`, `SetupMode`, db certificates, dbx digest; BlackLotus (KB5025885) revocation status
- **VBS/HVCI** - regression from running to off is flagged
- **BitLocker operational log** - events since boot (a recovery-mode boot means the sealed key rejected the boot chain)

## Honest limits

- A **kernel-level attacker controls what the OS reports** - files, even TBS responses. BootSeal raises the bar enormously against every realistic consumer bootkit and ESP writer, but the paranoid-tier check is *external*: verify from WinPE, or compare the printed baseline digest out-of-band. Remote attestation is on the roadmap.
- The baseline itself is protected by digest history, not by hardware yet. Signing it with a TPM-resident NCrypt key is on the roadmap.
- A firmware password + Secure Boot enabled still matters at layer zero: BootSeal *detects* tampering; it cannot stop someone booting from USB in the first place.
- Windows updates legitimately rewrite bootmgr/BCD/dbx. Expect `BootChainChanged`/`PolicyChanged` verdicts after updates - confirm against update history, then `baseline --force --reason "KB update"`.

## Building

```text
scripts\ci.cmd                 # or: powershell -ExecutionPolicy Bypass -File scripts\ci.ps1
```

Local CI runs the exact steps of [.github/workflows/ci.yml](.github/workflows/ci.yml) on your machine: Release build, the full test suite (36 tests, offline fixtures), and a CLI smoke check. Run it from an **elevated** shell to also exercise the hardware paths (TPM, ESP, Secure Boot) - non-elevated runs verify the build and test suite, which is the gate.

To run the pieces by hand:

```text
dotnet build -c Release
tests\BootSeal.Tests\bin\Release\net10.0\BootSeal.Tests.exe
```

Pure-fixture tests run everywhere (CI included); anything needing a real TPM, elevation, or the ESP degrades gracefully and is exercised on real hardware.

## Lineage

BootSeal extracts and completes the boot-integrity thread that started in [SystemMonitor](https://github.com/dparksports/SystemMonitor) (now AutoCommand): the UEFI db/dbx watcher, the DBX brick-safety checks, and the boot-timeline tracker - with the missing half added: TPM measured-boot evidence, a signed-verdict engine, and real fixtures. The sigcheck dependency is gone; the PE image hash is computed natively.

Apache-2.0. No telemetry, nothing leaves the machine.
