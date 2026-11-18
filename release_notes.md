## 2026.11.17.5

- **`allowlist` command** - declare trust for intentional configurations (dual-boot loaders like `\EFI\ubuntu`, third-party boot managers, custom partition type GUIDs) so dual-boot machines stop crying wolf. Only relaxes "unknown folder/GUID" patterns; structural rules (writable+executable sections, lookalikes, scripts, MSR inflation, gaps) always stay on.
- **Release automation** - `scripts\release.ps1 -Version <n>` runs the entire pipeline: version bump → local CI gate → self-contained publish → zip + SHA256 checksums → commit + tag → GitHub release with notes extracted from `release_notes.md`.
- **`--store` on `attest`** - point at a copied baseline directory (WinPE workflows).
- 79 fixture tests (up from 75) gate the allow-list filtering.

## 2026.11.17.4

- **Windows Update correlation** - servicing context (KB ids + build revision, both locale-free) is captured with every verify and recorded in the baseline: `BootChainChanged` now says "`updates KB5034441, KB5025885 - rebase if you recognize them`" vs "`no Windows updates in 14 days - UNEXPLAINED`".
- **Enablement guidance** - detection regressions carry the fix: Secure Boot off → firmware path to re-enable; Setup Mode → restore factory keys; VBS off → Memory Integrity settings; WinRE disabled → `reagentc /enable`.
- **KB5025885 enforcement status** - `dbx-check` now shows the full BlackLotus-hardening picture: revocation presence, SKUSiPolicy.p7b staging, the AvailableUpdates bitmask, and HVCI running - with an explicit "hardened / not hardened yet" verdict.
- **WinPE companion** - `verify --offline --store <dir>` runs the full disk-level comparison (ESP, BCD, WinRE, partitions, Secure Boot policy, anomaly patterns) from outside the running OS - the one context a kernel-level attacker cannot influence. WinPE is auto-detected and hinted; `--store` points at a basline copied to the USB.
- 75 fixture tests (up from 66) gate the new verdict paths.

## 2026.11.17.3

- **TPM-signed baseline** - manifests are signed by a TPM-resident key (Microsoft Platform Crypto Provider, PKCS#1 SHA-256); every load verifies the signature in software against the exported public key. Baseline rewrites by anything that cannot call your TPM now fail as `BaselineTampered`.
- **Hash-chained history** - verdict entries commit to their predecessor; the genesis entry anchors the creation-time digest. Edits, deletions, reordering, or silent baseline replacement break the chain and surface as critical findings.
- **`attest` command** - prints the full out-of-band block (baseline digest, creation digest, key fingerprint, signature state, chain head, current PCRs) for comparison against an offline copy - the only check a kernel-level adversary cannot forge.
- **`verify --attest <fingerprint>`** - fails hard when the signing key differs from your recorded fingerprint.
- 66 fixture tests gate all of the above (managed-RSA signer stand-in exercises the signature and chain logic everywhere; the TPM path exercises on real hardware).

## 2026.11.17.2

- **`install` / `uninstall`** - one command registers the boot-time gate (ONSTART, SYSTEM) and the logon alert task; no more hand-written `schtasks` lines.
- **`scan`** - baseline-free anomaly patterns on the boot partitions: unknown EFI folders, homoglyph and typosquat names, scripts where nothing should execute, writable+executable PE sections in boot binaries, inflated MSR, unallocated gaps, unknown partition GUIDs, tiny winre.wim, testsigning load options. The same heuristics run inside every `verify` and even before any baseline exists (new `AnomalyDetected` verdict).
- **Guided baseline** - `baseline` shows exactly what it is about to trust and asks you to type `TRUST` (`--yes` for automation) so an already-compromised machine is never blessed silently.
- **Alerting** - critical verdicts land in the Application event log and as a desktop dialog at next logon via the alert task.
- **Locale-free WinRE location** - ReAgent.xml is parsed before the (English-only) `reagentc` text; WinRE detection degrades gracefully on non-English systems.
- GPT layout now records sector size for accurate gap math; 63 fixture tests (up from 36) gate all of the above.

## 2026.11.17.1

First release of BootSeal.

**What it answers, at every boot:**

1. Did anything rewrite the EFI System Partition after this machine booted? (Current files vs the TCG measurements the boot chain made at startup.)
2. Is the chain that executed at boot still the trusted one? (TPM PCRs 0-7 vs your baseline.)
3. Does everything on disk still match the baseline? (ESP contents, BCD store, winre.wim, raw GPT layout, Secure Boot db/dbx.)

**Requirements:** Windows 10/11, UEFI + GPT, TPM 2.0, administrator. No installer - unzip and run.

**Five minutes:**

```text
BootSeal.exe status                  # TPM, PCRs, Secure Boot, VBS at a glance
BootSeal.exe baseline                # once, on a machine you trust; record the printed digest off-machine
BootSeal.exe verify                  # after every boot (exit 2 = tamper suspected)
BootSeal.exe dbx-check               # BlackLotus revocation status + bootloader brick-safety
BootSeal.exe install                 # register the boot-time gate + logon alert
```

**Verdicts:** Clean · TamperedSinceBoot (critical) · BootChainChanged (review) · FirmwareChanged (critical - the LoJax signature) · BaselineDrift · PolicyChanged (review) · PolicyRegression (critical - Secure Boot off / Setup Mode) · Inconclusive.

Exit codes for automation: 0 clean, 1 needs review, 2 tamper suspected, 3 error.

**Verified:** 36 offline fixture tests green; self-contained exe runs with no .NET install. Hardware paths (TBS, mountvol, UEFI variables) exercise on real machines - run `scripts\ci.ps1` from an elevated shell on your own box to gate releases the same way.

**Verify your download (SHA-256):** see `checksums.txt` alongside the zip.

**Honest limits** (full list in the README): a kernel-level attacker controls what the OS reports, including TBS responses - for paranoid-tier verification, check from WinPE or compare the printed baseline digest out-of-band. Baseline integrity is protected by digest history, not hardware signing yet. Windows updates legitimately rewrite bootmgr/BCD/dbx - expect review verdicts after updates, then `baseline --force --reason "KB update"`.

Apache-2.0. No telemetry, nothing leaves the machine.
