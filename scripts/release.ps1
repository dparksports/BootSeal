# BootSeal release automation - the whole pipeline that used to be manual:
#   version bump -> local CI gate -> publish -> zip + SHA256 -> commit -> tag -> push -> GitHub release
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 2026.11.17.5
#
# Requirements: clean tree, gh CLI authenticated, and a `## <Version>` section in
# release_notes.md (write the notes BEFORE releasing - the release gate reads them).

param(
    [Parameter(Mandatory = $true)]
    [string]$Version
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$tag = "v$Version"

function Fail($message) {
    Write-Host "RELEASE ABORTED: $message" -ForegroundColor Red
    exit 1
}

Push-Location $root
try {
    # ---- pre-flight
    $dirty = git status --porcelain
    if ($dirty) { Fail "working tree is dirty - commit or stash first." }

    git fetch origin main --quiet
    $behind = git rev-list HEAD..origin/main --count
    if ([int]$behind -gt 0) { Fail "local main is $behind commit(s) behind origin/main - pull first." }

    if ($tag -match '[^A-Za-z0-9._-]') { Fail "tag '$tag' contains characters git tags do not allow." }

    # ---- release notes for this version must already be written
    $notes = Select-String -Path "$root\release_notes.md" -Pattern "^## $([regex]::Escape($Version))\b"
    if (-not $notes) { Fail "release_notes.md has no '## $Version' section - write the notes first, then release." }

    gh auth status 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "gh CLI is not authenticated." }

    # ---- version bump (ToolVersion const + csproj)
    Write-Host "== version bump: $Version ==" -ForegroundColor Cyan
    $cliCsproj = "$root\src\BootSeal.Cli\BootSeal.Cli.csproj"
    (Get-Content $cliCsproj -Raw) -replace '<Version>[^<]+</Version>', "<Version>$Version</Version>" |
        Set-Content $cliCsproj -NoNewline
    $programCs = "$root\src\BootSeal.Cli\Program.cs"
    (Get-Content $programCs -Raw) -replace 'ToolVersion = "BootSeal [^"]+"', "ToolVersion = ""BootSeal $Version""" |
        Set-Content $programCs -NoNewline
    Select-String -Path $programCs -Pattern 'ToolVersion = ' | ForEach-Object { Write-Host "  $($_.Line.Trim())" }

    # ---- local CI gate (build + 75-test suite + smoke)
    Write-Host "== local CI gate ==" -ForegroundColor Cyan
    & powershell -NoProfile -ExecutionPolicy Bypass -File "$root\scripts\ci.ps1"
    if ($LASTEXITCODE -ne 0) { Fail "local CI failed - fix before releasing." }

    # ---- publish self-contained single-file
    Write-Host "== publish ==" -ForegroundColor Cyan
    & dotnet publish "$root\src\BootSeal.Cli" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o "$root\publish"
    if ($LASTEXITCODE -ne 0) { Fail "publish failed." }

    $stage = "$root\release-stage"
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Path $stage | Out-Null
    Copy-Item "$root\publish\BootSeal.Cli.exe" "$stage\BootSeal.exe"
    Copy-Item "$root\README.md", "$root\LICENSE" $stage

    # ---- zip + checksums
    Write-Host "== package ==" -ForegroundColor Cyan
    $zip = "$root\BootSeal-$Version-win-x64.zip"
    Compress-Archive -Path "$stage\*" -DestinationPath $zip -Force
    $hash = (Get-FileHash -Algorithm SHA256 $zip).Hash
    "$hash  BootSeal-$Version-win-x64.zip" | Set-Content "$root\checksums.txt"
    Write-Host "  $zip ($([math]::Round((Get-Item $zip).Length / 1MB, 1)) MB)"
    Write-Host "  SHA256 $hash"

    # ---- commit, tag, push
    Write-Host "== tag & push ==" -ForegroundColor Cyan
    git add -A
    git commit -q -m "release: $tag`n`nGate: local CI green. Artifact: self-contained win-x64 single-file CLI, SHA-256 checksummed."
    if ($LASTEXITCODE -ne 0) { Fail "commit failed (version bump produced no changes?)." }
    git tag -a $tag -m "BootSeal $tag"
    git push -q origin main
    git push -q origin $tag
    if ($LASTEXITCODE -ne 0) { Fail "push failed." }

    # ---- GitHub release
    Write-Host "== GitHub release ==" -ForegroundColor Cyan
    # Extract this version's section from release_notes.md (from '## Version' to next '## ').
    $allLines = Get-Content "$root\release_notes.md"
    $start = ($allLines | Select-String -SimpleMatch "## $Version" | Select-Object -First 1).LineNumber
    $bodyLines = @()
    foreach ($line in $allLines[$start..($allLines.Count - 1)]) {
        if ($line -match '^## ' -and $bodyLines.Count -gt 0) { break }
        if ($line -notmatch "^## $([regex]::Escape($Version))") { $bodyLines += $line }
    }
    $notesFile = "$root\.release-body.md"
    $bodyLines -join "`r`n" | Set-Content $notesFile

    gh release create $tag --title "BootSeal $tag" --notes-file $notesFile `
        "BootSeal-$Version-win-x64.zip" "checksums.txt"
    if ($LASTEXITCODE -ne 0) { Fail "gh release create failed - the tag is pushed; create the release manually with the staged assets." }
    Remove-Item $notesFile -Force

    Remove-Item $stage, $zip, "$root\checksums.txt" -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host "RELEASE OK: $tag is live." -ForegroundColor Green
    Write-Host "Reminder: releases are unsigned - users see a SmartScreen prompt. Sign binaries with" -ForegroundColor Yellow
    Write-Host "signtool + a trusted code-signing certificate to remove that friction (see README)." -ForegroundColor Yellow
}
finally {
    Pop-Location
}
