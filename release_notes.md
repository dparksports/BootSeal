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
schtasks /create /tn BootSeal /sc onstart /ru SYSTEM /tr "C:\path\BootSeal.exe verify"
```

**Verdicts:** Clean · TamperedSinceBoot (critical) · BootChainChanged (review) · FirmwareChanged (critical - the LoJax signature) · BaselineDrift · PolicyChanged (review) · PolicyRegression (critical - Secure Boot off / Setup Mode) · Inconclusive.

Exit codes for automation: 0 clean, 1 needs review, 2 tamper suspected, 3 error.

**Verified:** 36 offline fixture tests green; self-contained exe runs with no .NET install. Hardware paths (TBS, mountvol, UEFI variables) exercise on real machines - run `scripts\ci.ps1` from an elevated shell on your own box to gate releases the same way.

**Verify your download (SHA-256):** see `checksums.txt` alongside the zip.

**Honest limits** (full list in the README): a kernel-level attacker controls what the OS reports, including TBS responses - for paranoid-tier verification, check from WinPE or compare the printed baseline digest out-of-band. Baseline integrity is protected by digest history, not hardware signing yet. Windows updates legitimately rewrite bootmgr/BCD/dbx - expect review verdicts after updates, then `baseline --force --reason "KB update"`.

Apache-2.0. No telemetry, nothing leaves the machine.
