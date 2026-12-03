#Requires -Version 5.1
<#
.SYNOPSIS
    用 YubiKey 核准並發布 GitHub Actions 建好的草稿版本（Approve a draft release with the YubiKey）。

.DESCRIPTION
    與 cbxshell-rs 相同的發行標準：CI 只會建立「草稿」Release，使用者看不到。這個腳本：
      1. 以 git verify-tag 確認標籤是你用 YubiKey 簽的，且金鑰在 assets\release-approvers.pub
      2. 下載草稿裡的 exe 與 SHA256SUMS.txt，核對 exe 的 SHA-256 與清單一致，顯示給你確認
      3. 你輸入 yes 後，用 YubiKey 對 SHA256SUMS.txt 簽章（gpg --detach-sign --armor），
         本機驗證一次，上傳 SHA256SUMS.txt.asc
      4. 把草稿改為正式發布

    QR Reader RS 沒有自動更新：這份簽章讓使用者能用 https://github.com/<帳號>.gpg 的公鑰確認
    下載的檔案是你本人核准的（gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt）。

.PARAMETER Tag
    要核准的標籤，例如 v0.1.0。

.PARAMETER NoPublish
    只上傳簽章，不把草稿改為正式發布。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\approve-release.ps1 -Tag v0.1.0
#>
param(
    [Parameter(Mandatory = $true)][string]$Tag,
    [string]$Repo = '',
    [switch]$NoPublish
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$cfg = Import-PowerShellDataFile -LiteralPath (Join-Path $Root 'release.config.psd1')
if (-not $Repo) { $Repo = $cfg.Repo }

function Fail([string]$msg) {
    Write-Host "`n[錯誤] $msg" -ForegroundColor Red
    exit 1
}
function Step([string]$msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }

if ($Tag -notmatch '^v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$') { Fail "標籤格式應為 vX.Y.Z：$Tag" }
$Version = $Matches[1]
$Asset = $cfg.AssetFormat -f $Version

# ---------------------------------------------------------------------------------------
Step '檢查工具與金鑰'
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { Fail '找不到 GitHub CLI（winget install GitHub.cli，然後 gh auth login）' }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail '找不到 git' }
$Gpg = ((& git -C $Root config gpg.program) -join '').Trim()
if (-not $Gpg -or -not (Test-Path -LiteralPath $Gpg)) {
    $Gpg = @("${env:ProgramFiles(x86)}\GnuPG\bin\gpg.exe", "$env:ProgramFiles\GnuPG\bin\gpg.exe") |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if (-not $Gpg) { Fail '找不到 GnuPG，請先執行 scripts\setup-gpg-signing.ps1' }
$GpgKey = ((& git -C $Root config user.signingkey) -join '').Trim().TrimEnd('!')
if (-not $GpgKey) { Fail '沒有設定 user.signingkey，請先執行 scripts\setup-gpg-signing.ps1' }
$ssh = ((& $Gpg --export-ssh-key "$GpgKey!" 2>$null) -join '').Trim()
if ($ssh -notmatch '^ssh-ed25519 (\S+)') { Fail "無法匯出 $GpgKey 的公開金鑰值" }
$approvers = Join-Path $Root 'assets\release-approvers.pub'
if (-not (Select-String -LiteralPath $approvers -SimpleMatch "openpgp ssh-ed25519 $($Matches[1])" -Quiet)) {
    Fail '這把金鑰不在 assets\release-approvers.pub。'
}

# ---------------------------------------------------------------------------------------
Step "確認標籤 $Tag 有 YubiKey 簽章"
& git -C $Root fetch --quiet origin "refs/tags/${Tag}:refs/tags/$Tag" 2>$null
& git -C $Root verify-tag $Tag
if ($LASTEXITCODE -ne 0) { Fail "git verify-tag $Tag 失敗：標籤未簽章或不是允許的金鑰" }

# ---------------------------------------------------------------------------------------
Step "下載草稿 Release $Tag"
$work = Join-Path $env:TEMP "qr-reader-rs-approve-$Version"
if (Test-Path $work) { Remove-Item -LiteralPath $work -Recurse -Force }
New-Item -ItemType Directory -Path $work | Out-Null
& gh release download $Tag -R $Repo -p $Asset -p 'SHA256SUMS.txt' -D $work
if ($LASTEXITCODE -ne 0) { Fail 'gh release download 失敗（草稿是否已建好？）' }
$exe = Join-Path $work $Asset
$sums = Join-Path $work 'SHA256SUMS.txt'
if (-not (Test-Path $exe) -or -not (Test-Path $sums)) { Fail "草稿缺少 $Asset 或 SHA256SUMS.txt" }

$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
$listed = Get-Content -LiteralPath $sums | Where-Object { $_ -match "^([0-9a-f]{64})\s+$([regex]::Escape($Asset))$" } |
    ForEach-Object { $Matches[1] } | Select-Object -First 1
if ($listed -ne $sha) { Fail "SHA256SUMS.txt 與下載的 exe 不符（清單 $listed，實際 $sha）" }
$size = (Get-Item -LiteralPath $exe).Length
$commit = (& git -C $Root rev-list -n 1 $Tag) -join ''
Write-Host ''
Write-Host "    版本      $Version"
Write-Host "    標籤提交  $commit"
Write-Host "    執行檔    $Asset（$size 位元組）"
Write-Host "    SHA-256   $sha" -ForegroundColor Yellow
Write-Host ''
Write-Host '    SHA256SUMS.txt：' -ForegroundColor DarkGray
Get-Content -LiteralPath $sums | ForEach-Object { Write-Host "      $_" -ForegroundColor DarkGray }
Write-Host ''
$answer = Read-Host '確認要核准並發布這個版本？輸入 yes 繼續'
if ($answer -ne 'yes') { Fail '已取消' }

# ---------------------------------------------------------------------------------------
Step '以 YubiKey 簽署 SHA256SUMS.txt（請輸入 OpenPGP PIN；若有設觸碰原則請觸碰）'
& $Gpg --batch --yes --armor --detach-sign --digest-algo SHA512 --local-user "$GpgKey!" -o "$sums.asc" $sums
if ($LASTEXITCODE -ne 0 -or -not (Test-Path "$sums.asc")) { Fail 'gpg --detach-sign 失敗' }
& $Gpg --verify "$sums.asc" $sums
if ($LASTEXITCODE -ne 0) { Fail '本機驗證簽章失敗' }

# ---------------------------------------------------------------------------------------
Step '上傳 SHA256SUMS.txt.asc'
& gh release upload $Tag "$sums.asc" -R $Repo --clobber
if ($LASTEXITCODE -ne 0) { Fail 'gh release upload 失敗' }

if ($NoPublish) {
    Write-Host "`n已上傳簽章；草稿尚未發布（-NoPublish）。" -ForegroundColor Green
} else {
    Step '發布 Release'
    & gh release edit $Tag -R $Repo --draft=false --latest
    if ($LASTEXITCODE -ne 0) { Fail 'gh release edit 失敗' }
    Write-Host "`n$Tag 已核准並發布：https://github.com/$Repo/releases/tag/$Tag" -ForegroundColor Green
}
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
