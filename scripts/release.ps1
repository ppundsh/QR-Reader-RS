#Requires -Version 5.1
<#
.SYNOPSIS
    Bump the version, build + test, commit, YubiKey-signed tag and push – GitHub Actions
    then builds a DRAFT release; publish it with scripts\approve-release.ps1.

.DESCRIPTION
    Release standard of cbxshell-rs (signed tag -> draft -> YubiKey approval):
      1. validate x.y.z, refuse existing local/remote tags (unless -Force)
      2. set the version in Cargo.toml (single source of truth) and Cargo.lock
      3. run scripts\build-windows.ps1 (SBOM regeneration, tests, release build)
      4. git commit "chore(release): vX.Y.Z" + signed tag vX.Y.Z (git tag -s, YubiKey OpenPGP;
         set up once with scripts\setup-gpg-signing.ps1)
      5. git push, git push origin vX.Y.Z
      6. after the workflow finished: scripts\approve-release.ps1 -Tag vX.Y.Z

.EXAMPLE
    release.cmd patch        # 0.1.0 -> 0.1.1 (also: minor, major)
.EXAMPLE
    release.cmd 0.2.0
    powershell -ExecutionPolicy Bypass -File scripts\release.ps1 0.2.0 -Force
#>
param(
    [string]$Version,
    [switch]$Force,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location -LiteralPath $Root
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Fail([string]$msg) {
    Write-Host "[FAIL] $msg" -ForegroundColor Red
    exit 1
}

# Runs a native command through cmd.exe (stderr merged, shown on screen);
# returns $true on exit code 0. Output goes to the host, not the pipeline.
function Run([string]$cmd, [switch]$IgnoreError) {
    Write-Host "> $cmd" -ForegroundColor DarkGray
    cmd /d /c "$cmd 2>&1" | ForEach-Object { Write-Host "    $_" }
    $code = $LASTEXITCODE
    if ($code -ne 0 -and -not $IgnoreError) { Fail "command failed (exit $code): $cmd" }
    return ($code -eq 0)
}

# Signing step (YubiKey): on failure (PIN prompt missed, touch timeout) let the user retry
# instead of aborting half-way through the release.
function RunSigned([string]$cmd) {
    while ($true) {
        Write-Host '    >>> YubiKey: enter the PIN if asked, touch the key when it blinks <<<' -ForegroundColor Yellow
        if (Run $cmd -IgnoreError) { return }
        Write-Host '    Signing failed (PIN window behind other windows? touch timed out?).' -ForegroundColor Yellow
        $a = Read-Host '    Press Enter to retry, or type q to abort'
        if ($a -eq 'q') { Fail "aborted: $cmd" }
    }
}

$cargoToml = Join-Path $Root 'Cargo.toml'
$lines = [IO.File]::ReadAllText($cargoToml) -split "`n"

# version line inside [package]
$pkgIdx = -1; $verIdx = -1
for ($i = 0; $i -lt $lines.Count; $i++) {
    $l = $lines[$i].TrimEnd("`r")
    if ($l -match '^\[package\]\s*$') { $pkgIdx = $i; continue }
    if ($pkgIdx -ge 0 -and $l -match '^\[') { break }
    if ($pkgIdx -ge 0 -and $l -match '^version\s*=\s*"([^"]+)"') { $verIdx = $i; $current = $Matches[1]; break }
}
if ($verIdx -lt 0) { Fail 'version not found in [package] of Cargo.toml' }

if (-not $Version) {
    Write-Host "Current version: $current"
    $Version = Read-Host 'New version (x.y.z, or patch / minor / major)'
}
$Version = $Version.Trim().TrimStart('v')
if ($Version -in @('patch', 'minor', 'major')) {
    if ($current -notmatch '^(\d+)\.(\d+)\.(\d+)$') { Fail "current version '$current' is not x.y.z" }
    $ma = [int]$Matches[1]; $mi = [int]$Matches[2]; $pa = [int]$Matches[3]
    switch ($Version) {
        'patch' { $pa++ }
        'minor' { $mi++; $pa = 0 }
        'major' { $ma++; $mi = 0; $pa = 0 }
    }
    $Version = "$ma.$mi.$pa"
}
if ($Version -notmatch '^\d+\.\d+\.\d+$') { Fail "Invalid version '$Version'. Use x.y.z (e.g. 1.0.0)" }
$tag = "v$Version"
Write-Host "==> Preparing release $tag (current $current)" -ForegroundColor Cyan

if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail 'git not found' }
$signingKey = ((cmd /d /c "git config user.signingkey") -join '').Trim()
if (-not $signingKey) { Fail 'commit/tag signing is not set up – run scripts\setup-gpg-signing.ps1 first' }
cmd /d /c "git rev-parse --is-inside-work-tree >nul 2>&1"
if ($LASTEXITCODE -ne 0) { Fail 'not a git repository (git init + add the GitHub remote first)' }

# signing pre-flight before the (long) build: unlocks the card PIN while you are watching
$gpg = ((cmd /d /c "git config gpg.program") -join '').Trim()
if (-not $gpg) { $gpg = 'gpg' }
Write-Host '==> Signing pre-flight' -ForegroundColor Cyan
RunSigned "echo release-preflight| `"$gpg`" --local-user $signingKey --clearsign >nul"

# 0. working tree: the release commit must contain only the version bump (same rule as cbxshell-rs)
$dirty = (cmd /d /c "git status --porcelain --untracked-files=no") -join "`n"
if ($dirty) {
    Write-Host $dirty
    Fail 'uncommitted changes to tracked files – commit (or stash) them first'
}

# 1. existing tags
cmd /d /c "git rev-parse -q --verify refs/tags/$tag >nul 2>&1"
if ($LASTEXITCODE -eq 0) {
    if ($Force) { Write-Host "    Local tag $tag exists, deleting (-Force)" -ForegroundColor Yellow; Run "git tag -d $tag" | Out-Null }
    else { Fail "Tag $tag already exists locally. Use -Force to overwrite." }
}
$remote = (cmd /d /c "git ls-remote --tags origin $tag 2>nul") -join ''
if ($LASTEXITCODE -ne 0) {
    Write-Host '    Warning: could not check remote tags (network?). Proceeding...' -ForegroundColor Yellow
} elseif ($remote.Trim()) {
    if ($Force) { Write-Host "    Remote tag $tag exists, it will be overwritten on push (-Force)" -ForegroundColor Yellow }
    else { Fail "Tag $tag already exists on remote. Use -Force to overwrite." }
}

# 2. bump Cargo.toml (+ Cargo.lock)
$lines[$verIdx] = $lines[$verIdx] -replace '^version\s*=\s*"[^"]+"', "version = `"$Version`""
[IO.File]::WriteAllText($cargoToml, ($lines -join "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "    Updated Cargo.toml -> $Version" -ForegroundColor Green
Run 'cargo update --workspace --offline' | Out-Null

# 3. build + test (+ SBOM regeneration) with the normal build script
if (-not $SkipBuild) {
    & (Join-Path $Root 'scripts\build-windows.ps1')
    if ($LASTEXITCODE -ne 0) { Fail 'build failed – nothing was committed or pushed (see checks.log)' }
}

# 4. commit + annotated tag
Run 'git add Cargo.toml Cargo.lock sbom.tsv sbom.cdx.json THIRD-PARTY-LICENSES.txt' | Out-Null
cmd /d /c "git diff --cached --quiet"
if ($LASTEXITCODE -ne 0) {
    RunSigned "git commit -S -m `"chore(release): $tag`""
} else {
    Write-Host '    Nothing to commit (version unchanged), tagging HEAD' -ForegroundColor DarkGray
}
RunSigned "git tag -s $tag -m `"Release $tag`""
Run "git verify-tag $tag" | Out-Null

# 5. push
Run 'git push' | Out-Null
if ($Force) { Run "git push origin $tag --force" | Out-Null } else { Run "git push origin $tag" | Out-Null }

$url = ((cmd /d /c "git remote get-url origin") -join '').Trim() -replace '\.git$', '' -replace '^git@github\.com:', 'https://github.com/'
Write-Host ''
Write-Host "Release $tag pushed. GitHub Actions verifies the tag signature and builds a DRAFT:" -ForegroundColor Green
Write-Host "  $url/actions" -ForegroundColor Green
Write-Host 'When it has finished, approve and publish it with the YubiKey:' -ForegroundColor Green
Write-Host "  powershell -ExecutionPolicy Bypass -File scripts\approve-release.ps1 -Tag $tag" -ForegroundColor Green
