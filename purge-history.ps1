#Requires -Version 5.1
<#
.SYNOPSIS
    Replaces the entire git history with ONE fresh commit of the current working tree and
    force-pushes it, so earlier commits (and anything private in them) can no longer be
    recovered from `git log` / `git clone`.

    (Same procedure as cbxshell-rs.) Safety rails:
      * refuses to run unless build.cmd passed on the current sources (checks.log "BUILD OK");
      * scans the files about to be committed for build-machine paths, user names and e-mails;
      * writes a full backup bundle of the OLD history OUTSIDE the repository first;
      * requires typing PURGE before anything destructive happens.
#>
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

function Fail($msg) { Write-Host "`n[ABORTED] $msg" -ForegroundColor Red; exit 1 }
function Invoke-Git { & git.exe @args; if ($LASTEXITCODE -ne 0) { Fail "git $($args -join ' ') failed ($LASTEXITCODE)" } }

if (-not (Test-Path (Join-Path $Root '.git'))) { Fail 'Not a git repository.' }
$branch = (& git.exe rev-parse --abbrev-ref HEAD).Trim()
if ($branch -eq 'HEAD') { Fail 'Detached HEAD - check out your main branch first.' }
$remoteUrl = (& git.exe config --get remote.origin.url)
if (-not $remoteUrl) { Fail 'No "origin" remote configured.' }

# ---- 1. Build/test gate ---------------------------------------------------------------------
$log = Join-Path $Root 'checks.log'
if (-not (Test-Path $log)) { Fail 'checks.log not found - run build.cmd first.' }
$logText = Get-Content $log -Raw
if ($logText -notmatch '(?m)^BUILD OK\s*$') { Fail 'checks.log does not end with "BUILD OK" - run build.cmd and fix the build/tests first.' }
$logTime = (Get-Item $log).LastWriteTimeUtc
$newer = Get-ChildItem -Recurse -File -Include *.rs, *.toml, *.ps1, *.yml -Path $Root |
    Where-Object { $_.FullName -notmatch '\\(target|dist|\.git)\\' -and $_.Name -ne 'purge-history.ps1' -and $_.LastWriteTimeUtc -gt $logTime }
if ($newer) { Fail ("Sources changed after the last successful build.cmd:`n  " + (($newer | ForEach-Object { $_.FullName.Substring($Root.Length + 1) }) -join "`n  ")) }

# ---- 2. Privacy scan of exactly what will be committed --------------------------------------
Write-Host '==> Scanning files that will be committed for private data...' -ForegroundColor Cyan
$needles = @()
if ($env:USERPROFILE) { $needles += $env:USERPROFILE }
$usersDir = 'Us' + 'ers'   # assembled so this script never contains the literal profile-path pattern
if ($env:USERNAME -and $env:USERNAME.Length -ge 3) { $needles += "\$usersDir\$($env:USERNAME)\"; $needles += "/$usersDir/$($env:USERNAME)/" }
$needles += $Root
$files = & git.exe ls-files --cached --others --exclude-standard
$hits = @()
foreach ($rel in $files) {
    $full = Join-Path $Root $rel
    if (-not (Test-Path $full -PathType Leaf)) { continue }
    if ((Get-Item $full).Length -gt 20MB) { $hits += "$rel : file larger than 20 MB (binary/artifact?)"; continue }
    $bytes = [System.IO.File]::ReadAllBytes($full)
    $text = [System.Text.Encoding]::UTF8.GetString($bytes) + [System.Text.Encoding]::Unicode.GetString($bytes)
    foreach ($n in $needles) {
        if ($text.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hits += "$rel : contains a build-machine path / user name" }
    }
    # Third-party license texts legitimately name their authors; images are binary.
    if ($rel -eq 'THIRD-PARTY-LICENSES.txt' -or $rel -like 'licenses/*' -or $rel -match '\.(png|ico)$') { continue }
    foreach ($m in [regex]::Matches($text, '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')) {
        $v = $m.Value
        # allowed: placeholders, the spoofing examples in README/tests, git@github.com, noreply
        if ($v -notmatch '(@example\.(com|org|invalid)|@evil\.(com|example)|^git@github\.com|@users\.noreply\.github\.com)$') { $hits += "$rel : e-mail address $v" }
    }
}
if ($hits) { Fail ("Private data found:`n  " + (($hits | Sort-Object -Unique) -join "`n  ")) }
Write-Host '    clean.' -ForegroundColor Green

# ---- 3. Show the plan and ask for explicit confirmation -------------------------------------
$author = "$((& git.exe config user.name)) <$((& git.exe config user.email))>"
if (-not (& git.exe config user.signingkey)) { Fail 'commit signing is not set up - run scripts\setup-gpg-signing.ps1 first.' }
$localTags = @(& git.exe tag -l)
$remoteTags = @(& git.exe ls-remote --tags origin | ForEach-Object { ($_ -split "`t")[1] } | Where-Object { $_ -and $_ -notmatch '\^\{\}$' } | ForEach-Object { $_ -replace '^refs/tags/', '' })
$remoteBranches = @(& git.exe ls-remote --heads origin | ForEach-Object { (($_ -split "`t")[1]) -replace '^refs/heads/', '' } | Where-Object { $_ -and $_ -ne $branch })
$commitCount = (& git.exe rev-list --count HEAD).Trim()
$backup = Join-Path (Split-Path -Parent $Root) ("{0}-history-backup-{1}.bundle" -f (Split-Path -Leaf $Root), (Get-Date -Format 'yyyyMMdd-HHmmss'))

Write-Host ''
Write-Host '================ HISTORY PURGE PLAN ================' -ForegroundColor Yellow
Write-Host "Remote            : $remoteUrl"
Write-Host "Branch            : $branch  ($commitCount commits will be replaced by 1)"
Write-Host "New commit author : $author"
Write-Host "Delete local tags : $(if ($localTags) { $localTags -join ', ' } else { '(none)' })"
Write-Host "Delete remote tags: $(if ($remoteTags) { $remoteTags -join ', ' } else { '(none)' })"
Write-Host "Delete remote branches (other than $branch): $(if ($remoteBranches) { $remoteBranches -join ', ' } else { '(none)' })"
Write-Host "Backup of OLD history (stays on this PC, contains the old data): $backup"
Write-Host '===================================================='
Write-Host 'This rewrites the public repository and cannot be undone on GitHub.' -ForegroundColor Red
$answer = Read-Host 'Type PURGE to continue'
if ($answer -cne 'PURGE') { Fail 'Cancelled by user.' }

# ---- 3b. Make sure the YubiKey can sign BEFORE touching anything ----------------------------
Write-Host '==> Test signature with the YubiKey (enter the OpenPGP PIN; touch the key when it blinks)...' -ForegroundColor Yellow
Write-Host '    The PIN window may open behind other windows - check the taskbar.' -ForegroundColor DarkGray
$gpgProg = (& git.exe config gpg.program)
if (-not $gpgProg) { $gpgProg = 'gpg' }
$signKey = (& git.exe config user.signingkey)
$probe = Join-Path $env:TEMP ("purge-sign-test-" + [Guid]::NewGuid().ToString('N') + '.txt')
[IO.File]::WriteAllText($probe, "purge-history signing test`n")
& $gpgProg --batch --yes --detach-sign --local-user $signKey -o "$probe.sig" $probe
$signOk = ($LASTEXITCODE -eq 0 -and (Test-Path "$probe.sig"))
Remove-Item -LiteralPath $probe, "$probe.sig" -ErrorAction SilentlyContinue
if (-not $signOk) { Fail 'The YubiKey could not sign (PIN / touch timed out?). Nothing was changed - run purge-history.cmd again.' }
Write-Host '    signing works.' -ForegroundColor Green

# ---- 4. Backup, squash, replace refs ---------------------------------------------------------
Invoke-Git bundle create $backup --all
Write-Host "==> Backup written: $backup" -ForegroundColor Green

$tmp = "squash-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
Invoke-Git checkout --orphan $tmp
Invoke-Git add -A
Write-Host '==> Signing the new commit with the YubiKey (OpenPGP PIN / touch)...' -ForegroundColor Yellow
& git.exe commit -q -S -m 'QR Reader RS: initial public history' -m 'Repository history was squashed into this single commit to remove private data from earlier revisions.'
if ($LASTEXITCODE -ne 0) {
    # Back to the original branch with the working tree untouched; nothing was pushed.
    & git.exe symbolic-ref HEAD "refs/heads/$branch"
    & git.exe reset -q
    Fail "Signing the commit failed - restored branch $branch, nothing was pushed. Run purge-history.cmd again."
}
Invoke-Git branch -D $branch
Invoke-Git branch -m $branch

foreach ($t in $localTags) { Invoke-Git tag -d $t }

# ---- 5. Publish ------------------------------------------------------------------------------
Invoke-Git push --force origin "${branch}:${branch}"
Invoke-Git branch --set-upstream-to "origin/$branch" $branch
foreach ($t in $remoteTags) { Invoke-Git push origin --delete "refs/tags/$t" }
foreach ($b in $remoteBranches) { Invoke-Git push origin --delete "refs/heads/$b" }

# ---- 6. Drop old objects locally --------------------------------------------------------------
Invoke-Git remote prune origin
Invoke-Git reflog expire --expire=now --all
Invoke-Git gc --prune=now --aggressive --quiet

Write-Host ''
Write-Host '==> Done. History now contains a single commit:' -ForegroundColor Green
& git.exe log --oneline
Write-Host ''
Write-Host 'Remaining manual steps on GitHub:' -ForegroundColor Yellow
Write-Host '  1. Delete old GitHub Releases (their assets were built from the old history).'
Write-Host '  2. Old commits stay reachable on GitHub by SHA until GitHub garbage-collects them;'
Write-Host '     to purge cached views immediately, contact GitHub Support (sensitive data removal).'
Write-Host '  3. Any other clone or fork still has the old history - re-clone or delete it.'
Write-Host "  4. When satisfied, delete the local backup bundle: $backup"
