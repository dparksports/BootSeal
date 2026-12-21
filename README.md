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

## Install

Download `BootSeal-<version>-win-x64.zip` from the [releases page](https://github.com/dparksports/BootSeal/releases/latest) (the current release also ships a `checksums.txt` to verify it against), unzip anywhere, and run `BootSeal.exe` from an elevated terminal. No installer, no runtime to install - the publish is self-contained. Releases are currently unsigned, so expect SmartScreen's "More info → Run anyway" prompt.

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

### Baseline trust anchors (tamper evidence)

The digest and key fingerprint printed at creation - **record both off-machine**. Three layers protect the reference:

1. **TPM signature** - the manifest is signed by a TPM-resident key (Microsoft Platform Crypto Provider, PKCS#1 SHA-256); `baseline.sig`/`baseline.pub` sit next to the manifest and every load verifies the signature in software. Rewrites by anything that cannot call your TPM fail verification and raise `BaselineTampered`.
2. **Hash-chained history** - each verdict entry commits to its predecessor, and the genesis entry anchors the creation-time digest. Edits, deletions, reordering, or silent baseline replacement break the chain.
3. **Out-of-band attestation** - `BootSeal attest` prints the digest, key fingerprint, creation anchor, current PCRs, and chain head; `verify --attest <fingerprint>` fails hard when the signing key differs from your recorded copy. This offline comparison is the only check a kernel-level adversary (who can call the local TPM too) cannot forge.

### Update correlation and guidance

Boot-file drift right after Windows updates is the *boring* shape; the same drift with no servicing activity is not. Every verify pulls the servicing context (KB ids from `Win32_QuickFixEngineering`, plus the build revision from the registry - both locale-free, and the UBR is recorded in the baseline), so verdicts tell you which world you are in: "`BootChainChanged` ... updates KB5034441, KB5025885 - if you recognize these, rebase" vs "`BootChainChanged` ... **UNEXPLAINED**". Detection regressions also carry the fix: Secure Boot off → the exact firmware path to re-enable it; WinRE disabled → `reagentc /enable`; VBS off → Memory Integrity settings.

### WinPE companion (external verification)

Boot a WinPE USB, run the same exe against the disk from *outside* the running OS - the one context a kernel-level attacker cannot influence:

```text
X:\> BootSeal.exe verify --offline --store D:\BootSeal
```

`--store` points at the directory holding your baseline (copy it to the USB first), and `--offline` says "I know there is no TPM/TCG here - judge the disk state" (WinPE is detected automatically and hinted). Full disk comparisons still run: ESP contents, BCD store, winre.wim, partition layout, Secure Boot policy, plus every anomaly pattern.

## Anomaly scanning (works before any baseline exists)

`verify` and `scan` both run baseline-free heuristics over the boot partitions - patterns that look wrong on *any* machine:

- **ESP inventory** - unknown `\EFI\` folders, homoglyph paths (Cyrillic `о` in "microsoft"), typosquat names (`botmgfw.efi`), scripts/autorun where nothing should execute, multi-MB stash files
- **PE structure** - writable**+**executable sections in boot binaries (no legitimate Windows boot component has them), unsigned PEs inside `\EFI\Microsoft\`
- **GPT geometry** - inflated MSR (stock is 16 MB; bigger is a known payload stash), unallocated gaps between partitions, unknown partition type GUIDs, duplicate ESPs
- **WinRE plausibility** - a tiny `winre.wim` (stock: hundreds of MB) is a replaced image
- **BCD semantics** (best-effort, keys are localized) - `testsigning`/`nointegritychecks` load options, hypervisor launch off, recovery disabled

### Allow-listing intentional configurations (dual boot, custom partitions)

Dual-booting Linux or running a third-party boot manager? Declare it once, and the "unknown EFI folder"/"unknown partition GUID" patterns stop firing - while every structural rule (writable+executable sections, lookalike names, scripts, MSR inflation) stays on:

```text
BootSeal allowlist add folder ubuntu          # \EFI\ubuntu\ becomes known
BootSeal allowlist add guid 01234567-89ab-cdef-0123-456789abcdef
BootSeal allowlist list
BootSeal allowlist remove folder ubuntu
```

The allow-list lives in `allowlist.json` next to the baseline and applies to `verify` and `scan`. It is trust you declared while calm, not a mute button.

## Releases

`scripts\release.ps1 -Version <yyyy.mm.dd.n>` runs the whole pipeline: version bump → local CI gate → self-contained publish → zip + SHA256 → commit + tag → push → GitHub release (notes come from the matching `## <version>` section in `release_notes.md` - write them first). Releases are currently **unsigned**: expect a SmartScreen "More info → Run anyway" prompt, which is exactly the behavior this tool teaches users to question. To fix that properly, sign the published `BootSeal.exe` with `signtool sign /fd SHA256 /tr <timestamp> /a` and a trusted code-signing certificate before packaging.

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

- A **kernel-level attacker controls what the OS reports** - files, even TBS responses. BootSeal raises the bar enormously against every realistic consumer bootkit and ESP writer, but the paranoid-tier check is *external*: verify from WinPE, run `attest`, or use `verify --attest` against your offline fingerprint copy. Remote attestation (fleet) is on the roadmap.
- The TPM signature is tamper-*evidence*, not tamper-*prevention*: a kernel attacker who calls the local TPM can re-sign. Only the offline fingerprint comparison catches that - which is why `attest` exists.
- A firmware password + Secure Boot enabled still matters at layer zero: BootSeal *detects* tampering; it cannot stop someone booting from USB in the first place.
- Windows updates legitimately rewrite bootmgr/BCD/dbx. Expect `BootChainChanged`/`PolicyChanged` verdicts after updates - confirm against update history, then `baseline --force --reason "KB update"`.

## Building

```text
scripts\ci.cmd                 # or: powershell -ExecutionPolicy Bypass -File scripts\ci.ps1
```

Local CI is the only CI - BootSeal deliberately does not use GitHub Actions. `scripts\ci.ps1` runs the full gate on your machine: Release build, the test suite (79 offline fixture tests), and a CLI smoke check. Run it from an **elevated** shell to also exercise the hardware paths (TPM, ESP, Secure Boot) - non-elevated runs verify the build and test suite, which is the gate.

To run the pieces by hand:

```text
dotnet build -c Release
tests\BootSeal.Tests\bin\Release\net10.0\BootSeal.Tests.exe
```

Pure-fixture tests run everywhere (CI included); anything needing a real TPM, elevation, or the ESP degrades gracefully and is exercised on real hardware.

## Lineage

BootSeal extracts and completes the boot-integrity thread that started in [SystemMonitor](https://github.com/dparksports/SystemMonitor) (now AutoCommand): the UEFI db/dbx watcher, the DBX brick-safety checks, and the boot-timeline tracker - with the missing half added: TPM measured-boot evidence, a signed-verdict engine, and real fixtures. The sigcheck dependency is gone; the PE image hash is computed natively.

No telemetry, nothing leaves the machine.

---

Copyright © 2026 Dan Park.
Released under the [Apache License 2.0](LICENSE).
Made with ❤️ in California.
