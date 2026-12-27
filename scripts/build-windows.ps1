#Requires -Version 5.1
<#
.SYNOPSIS
    一鍵檢查工具鏈、執行測試並建置 QR Reader RS（Windows）。

.DESCRIPTION
    步驟：
      1. 檢查 Rust (rustup/cargo)、MSVC C++ Build Tools
      2. 確保 .cargo\config.toml 存在且與 cargo-config.toml 相同（Control Flow Guard、靜態 CRT、只從 System32 載入 DLL）
      3. 產生 SBOM（sbom.tsv 嵌入程式的說明面板、sbom.cdx.json 為 CycloneDX 1.5）
         與 THIRD-PARTY-LICENSES.txt（所有編進 exe 的元件之授權全文，也嵌入程式）
      4. cargo deny check（RustSec 弱點公告、授權白名單、禁用套件、來源；需安裝 cargo-deny）
      5. cargo test（安全分析、Punycode、QR 解碼、SBOM 一致性測試）
      6. cargo build --release
      7. 複製到 dist\qr-reader-rs.exe 並記錄 SHA-256
    完整輸出寫入專案根目錄的 checks.log。

.PARAMETER InstallMissing
    缺少的工具用 winget 自動安裝（Rust、VS 2022 Build Tools），並以 cargo install 安裝 cargo-deny。

.PARAMETER Run
    建置完成後直接啟動程式。

.PARAMETER SkipTests
    略過 cargo test（只建置）。

.PARAMETER SkipDeny
    略過 cargo deny check（例如離線時無法下載 RustSec 弱點資料庫）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
    powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1 -InstallMissing
    powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1 -Run
#>
param(
    [switch]$InstallMissing,
    [switch]$Run,
    [switch]$SkipTests,
    [switch]$SkipDeny
)

$ErrorActionPreference = 'Continue'
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location -LiteralPath $Root
$Log = Join-Path $Root 'checks.log'
$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($Log, "QR Reader RS build log  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')`r`n", $utf8)
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Write-Log([string]$text) {
    [IO.File]::AppendAllText($Log, "$text`r`n", $utf8)
}

function Refresh-Path {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$machine;$user;$env:USERPROFILE\.cargo\bin"
}

function Test-Command([string]$name) {
    return [bool](Get-Command $name -ErrorAction SilentlyContinue)
}

# Runs a command through cmd.exe (stdout+stderr merged), shows it live and appends it to checks.log.
function Invoke-Step([string]$title, [string]$command) {
    Write-Host "==> $title" -ForegroundColor Cyan
    Write-Log "`r`n==== $title ====`r`n> $command"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    cmd /d /c "$command 2>&1" | ForEach-Object {
        Write-Host "    $_"
        Write-Log $_
    }
    $code = $LASTEXITCODE
    Write-Log "EXIT $code ($([int]$sw.Elapsed.TotalSeconds)s)"
    if ($code -ne 0) {
        Write-Host "[FAIL] $title (exit $code) — 詳見 checks.log" -ForegroundColor Red
        Write-Log 'BUILD FAILED'
        exit $code
    }
    Write-Host "[ OK ] $title ($([int]$sw.Elapsed.TotalSeconds)s)" -ForegroundColor Green
}

function Install-WithWinget([string]$id, [string]$extra = '') {
    if (-not (Test-Command 'winget')) {
        Write-Host "    找不到 winget，請手動安裝 $id" -ForegroundColor Yellow
        return
    }
    Invoke-Step "winget install $id" "winget install --id $id -e --accept-source-agreements --accept-package-agreements $extra"
    Refresh-Path
}

# Writes sbom.tsv (embedded in the exe, shown in the help panel) and sbom.cdx.json
# (CycloneDX 1.5) from `cargo tree`. Files are only rewritten when they change.
function Get-CargoDeps([string]$edges) {
    # --color never: CI sets CARGO_TERM_COLOR=always, which would wrap "(*)" in ANSI codes
    $lines = & cargo tree -e $edges --target x86_64-pc-windows-msvc --prefix none --locked --color never -f '{p}|{l}' 2>$null
    if ($LASTEXITCODE -ne 0) { throw "cargo tree failed ($edges)" }
    $map = @{}
    foreach ($raw in $lines) {
        $line = $raw -replace "$([char]27)\[[0-9;]*m", ''
        $i = $line.LastIndexOf('|')
        if ($i -lt 0) { continue }
        $t = $line.Substring(0, $i).Trim() -split '\s+'
        if ($t.Count -lt 2 -or $t[0] -eq 'qr-reader-rs') { continue }
        $lic = $line.Substring($i + 1).Replace(' (*)', '').Trim().Replace('/', ' OR ')
        $map["$($t[0])`t$($t[1].TrimStart('v'))"] = $lic
    }
    return $map
}

function Write-IfChanged([string]$path, [string]$content) {
    $old = if (Test-Path -LiteralPath $path) { [IO.File]::ReadAllText($path) } else { $null }
    if ($old -cne $content) {
        [IO.File]::WriteAllText($path, $content, (New-Object System.Text.UTF8Encoding($false)))
        return $true
    }
    return $false
}

function Json-Str([string]$s) { return '"' + $s.Replace('\', '\\').Replace('"', '\"') + '"' }

function Update-Sbom {
    $runtime = Get-CargoDeps 'normal,no-proc-macro'
    $all = Get-CargoDeps 'normal,build'
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($kind in 'runtime', 'build') {
        if ($kind -eq 'runtime') {
            $keys = [string[]]@($runtime.Keys)
        } else {
            $keys = [string[]]@($all.Keys | Where-Object { -not $runtime.ContainsKey($_) })
        }
        if ($keys.Length -eq 0) { continue }
        [Array]::Sort($keys, [StringComparer]::Ordinal)
        foreach ($k in $keys) {
            $nv = $k -split "`t"
            $rows.Add(@($kind, $nv[0], $nv[1], $all[$k]))
        }
    }
    $tsv = "# QR Reader RS SBOM - generated by scripts/build-windows.ps1 (cargo tree, target x86_64-pc-windows-msvc)`n"
    $tsv += "# kind`tname`tversion`tlicense    (kind: runtime = linked into the exe, build = compile-time only)`n"
    foreach ($r in $rows) { $tsv += ($r -join "`t") + "`n" }

    $appVer = '0.0.0'
    $m = Select-String -LiteralPath (Join-Path $Root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
    if ($m) { $appVer = $m.Matches[0].Groups[1].Value }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("{`n  ""bomFormat"": ""CycloneDX"",`n  ""specVersion"": ""1.5"",`n  ""version"": 1,`n")
    [void]$sb.Append("  ""metadata"": {`n    ""component"": {`n      ""type"": ""application"",`n      ""name"": ""qr-reader-rs"",`n      ""version"": $(Json-Str $appVer)`n    }`n  },`n")
    [void]$sb.Append("  ""components"": [")
    $first = $true
    foreach ($r in $rows) {
        if (-not $first) { [void]$sb.Append(',') }
        $first = $false
        $scope = if ($r[0] -eq 'runtime') { 'required' } else { 'excluded' }
        [void]$sb.Append("`n    {`n      ""type"": ""library"",`n      ""name"": $(Json-Str $r[1]),`n      ""version"": $(Json-Str $r[2]),`n")
        [void]$sb.Append("      ""purl"": $(Json-Str ("pkg:cargo/" + $r[1] + "@" + $r[2])),`n")
        [void]$sb.Append("      ""licenses"": [`n        {`n          ""expression"": $(Json-Str $r[3])`n        }`n      ],`n")
        [void]$sb.Append("      ""scope"": ""$scope""`n    }")
    }
    [void]$sb.Append("`n  ]`n}`n")

    $c1 = Write-IfChanged (Join-Path $Root 'sbom.tsv') $tsv
    $c2 = Write-IfChanged (Join-Path $Root 'sbom.cdx.json') $sb.ToString()
    $runtimeCount = @($rows | Where-Object { $_[0] -eq 'runtime' }).Count
    $msg = "SBOM: $($rows.Count) components ($runtimeCount runtime)" + $(if ($c1 -or $c2) { ', updated' } else { ', unchanged' })
    Write-Host "    $msg" -ForegroundColor DarkGray
    Write-Log $msg
}

# Writes THIRD-PARTY-LICENSES.txt: the license files of every crate linked into the
# exe (from the crate sources found via cargo metadata) plus the Rust standard library
# (licenses/rust-std). Identical texts are printed once. Embedded in the help panel and
# attached to releases.
function Get-NormalizedText([string]$path) {
    return [IO.File]::ReadAllText($path).Replace("`r`n", "`n").Replace("`r", "`n").TrimEnd()
}

function Update-ThirdParty {
    $json = & cargo metadata --format-version 1 --locked --color never --filter-platform x86_64-pc-windows-msvc 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
    $meta = ($json -join "`n") | ConvertFrom-Json
    $rows = @(Get-Content -LiteralPath (Join-Path $Root 'sbom.tsv') -Encoding UTF8 |
        Where-Object { $_.StartsWith("runtime`t") } | ForEach-Object { , ($_ -split "`t") })

    $rule = '=' * 78
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($l in @('QR Reader RS - third-party software notices', '',
            'qr-reader-rs.exe contains the components below. Their license texts follow.',
            'Generated by scripts/build-windows.ps1 from the crate sources (cargo metadata) - do not edit.',
            '', 'Components:')) { $out.Add($l) }
    foreach ($r in $rows) { $out.Add("  $($r[1]) $($r[2]) ($($r[3]))") }
    $out.Add('  Rust standard library (MIT OR Apache-2.0)')

    $seen = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    $sections = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rows) {
        $n = $r[1]; $v = $r[2]
        $pkg = $meta.packages | Where-Object { $_.name -ceq $n -and $_.version -ceq $v } | Select-Object -First 1
        if (-not $pkg) { throw "package $n $v not found in cargo metadata" }
        $dir = Split-Path -Parent $pkg.manifest_path
        $names = [string[]]@(Get-ChildItem -LiteralPath $dir -File |
            Where-Object { $_.Name -match '^(licen[cs]e|copying|copyright|notice)' } | ForEach-Object { $_.Name })
        [Array]::Sort($names, [StringComparer]::Ordinal)
        $src = if ($pkg.repository) { $pkg.repository } else { "https://crates.io/crates/$n" }
        $files = @($names | ForEach-Object { , @("$n/$_", (Join-Path $dir $_)) })
        $sections.Add(@("$n $v", $r[3], $src, $files))
    }
    $rd = Join-Path $Root 'licenses\rust-std'
    $rnames = [string[]]@(Get-ChildItem -LiteralPath $rd -File | ForEach-Object { $_.Name })
    [Array]::Sort($rnames, [StringComparer]::Ordinal)
    $sections.Add(@('Rust standard library', 'MIT OR Apache-2.0', 'https://github.com/rust-lang/rust',
            @($rnames | ForEach-Object { , @("rust-std/$_", (Join-Path $rd $_)) })))

    foreach ($sec in $sections) {
        foreach ($l in @('', $rule, $sec[0], "License: $($sec[1])", "Source: $($sec[2])", $rule)) { $out.Add($l) }
        foreach ($f in $sec[3]) {
            $text = Get-NormalizedText $f[1]
            $out.Add('')
            $out.Add("[$($f[0])]")
            if ($seen.ContainsKey($text)) {
                $out.Add("(same text as $($seen[$text]) above)")
            } else {
                $seen[$text] = $f[0]
                $out.Add($text)
            }
        }
    }
    $content = ($out -join "`n") + "`n"
    $changed = Write-IfChanged (Join-Path $Root 'THIRD-PARTY-LICENSES.txt') $content
    $msg = "THIRD-PARTY-LICENSES.txt: $($sections.Count) components" + $(if ($changed) { ', updated' } else { ', unchanged' })
    Write-Host "    $msg" -ForegroundColor DarkGray
    Write-Log $msg
}

# ---------------------------------------------------------------------------------------
# 1. Toolchain checks
# ---------------------------------------------------------------------------------------
Write-Host '==> 檢查建置工具' -ForegroundColor Cyan
Refresh-Path
$missing = @()

if (-not (Test-Command 'cargo')) {
    if ($InstallMissing) { Install-WithWinget 'Rustlang.Rustup' }
    if (-not (Test-Command 'cargo')) { $missing += 'Rust（winget install Rustlang.Rustup，或 https://rustup.rs）' }
}
if (Test-Command 'rustup') {
    # The manifest embedding and CFG hardening need the MSVC toolchain, not the GNU one.
    $active = (cmd /d /c "rustup show active-toolchain 2>&1") -join ' '
    Write-Log "rustup active toolchain: $active"
    if ($active -notmatch 'msvc') {
        # Only for this build (does not change your global rustup default).
        Write-Host '    預設 Rust 工具鏈不是 MSVC，本次建置改用 stable-x86_64-pc-windows-msvc' -ForegroundColor Yellow
        Invoke-Step 'rustup toolchain (msvc)' 'rustup toolchain install stable-x86_64-pc-windows-msvc --profile minimal'
        $env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-msvc'
    }
}

# MSVC linker: located through vswhere (installed with any VS 2017+ / Build Tools).
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$hasVc = $false
if (Test-Path $vswhere) {
    $vc = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    $hasVc = [bool]$vc
}
if (-not $hasVc) {
    if ($InstallMissing) {
        Install-WithWinget 'Microsoft.VisualStudio.2022.BuildTools' '--override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"'
        if (Test-Path $vswhere) {
            $vc = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
            $hasVc = [bool]$vc
        }
    }
    if (-not $hasVc) { $missing += 'Visual Studio 2022 Build Tools（勾選「使用 C++ 的桌面開發」）' }
}

if ($missing.Count -gt 0) {
    Write-Host "`n缺少以下建置工具：" -ForegroundColor Red
    $missing | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red; Write-Log "MISSING: $_" }
    Write-Host "`n可加上 -InstallMissing 參數自動安裝，安裝後請重新開啟 PowerShell 再執行一次。" -ForegroundColor Yellow
    exit 1
}
Invoke-Step 'cargo / rustc 版本' 'cargo --version && rustc --version'

# ---------------------------------------------------------------------------------------
# 2. Hardening flags (.cargo\config.toml)
# ---------------------------------------------------------------------------------------
$cargoCfg = Join-Path $Root '.cargo\config.toml'
$cfgTemplate = Join-Path $Root 'cargo-config.toml'
if (-not (Test-Path -LiteralPath $cargoCfg) -and (Test-Path -LiteralPath $cfgTemplate)) {
    New-Item -ItemType Directory -Force -Path (Join-Path $Root '.cargo') | Out-Null
    Copy-Item -LiteralPath $cfgTemplate -Destination $cargoCfg
    Write-Host '    已建立 .cargo\config.toml（Control Flow Guard、靜態 CRT、只從 System32 載入 DLL）' -ForegroundColor DarkGray
    Write-Log 'created .cargo\config.toml from cargo-config.toml'
} elseif (Test-Path -LiteralPath $cfgTemplate) {
    # An older copy would silently build without the newer flags. Never overwritten: it may hold own settings.
    $current, $expected = $cargoCfg, $cfgTemplate | ForEach-Object { [IO.File]::ReadAllText($_).Replace("`r`n", "`n").TrimEnd() }
    if ($current -cne $expected) {
        Write-Host '[FAIL] .cargo\config.toml 與 cargo-config.toml 的內容不同，建置出的執行檔可能缺少強化選項。' -ForegroundColor Red
        Write-Host '    更新方式：將 .cargo\config.toml 中自行加入的設定移到使用者資料夾的 .cargo\config.toml，' -ForegroundColor Yellow
        Write-Host '    刪除專案中的 .cargo\config.toml，再重新執行；本程式會由 cargo-config.toml 重新建立。' -ForegroundColor Yellow
        Write-Log 'FAILED: .cargo\config.toml differs from cargo-config.toml'
        exit 1
    }
}

# ---------------------------------------------------------------------------------------
# 3. SBOM (component list shown in the help panel + sbom.cdx.json)
# ---------------------------------------------------------------------------------------
Write-Host '==> 產生 SBOM 與第三方授權聲明' -ForegroundColor Cyan
try { Update-Sbom; Update-ThirdParty } catch {
    Write-Host "[FAIL] 產生 SBOM：$_" -ForegroundColor Red
    Write-Log "SBOM FAILED: $_"
    exit 1
}

# ---------------------------------------------------------------------------------------
# 4. cargo-deny: advisories (RustSec), licenses, bans, sources – rules in deny.toml
# ---------------------------------------------------------------------------------------
if (-not $SkipDeny) {
    if (-not (Test-Command 'cargo-deny') -and $InstallMissing) {
        Invoke-Step 'cargo install cargo-deny' 'cargo install --locked cargo-deny'
        Refresh-Path
    }
    if (Test-Command 'cargo-deny') {
        Invoke-Step 'cargo deny check' 'cargo deny --locked --color never check'
    } else {
        Write-Host '==> cargo deny check：未安裝 cargo-deny，略過（CI 一定會檢查）' -ForegroundColor Yellow
        Write-Host '    安裝：cargo install --locked cargo-deny（或加 -InstallMissing）' -ForegroundColor Yellow
        Write-Log "`r`n==== cargo deny check ====`r`nSKIPPED: cargo-deny not installed"
    }
}

# ---------------------------------------------------------------------------------------
# 5-6. Tests, build
# ---------------------------------------------------------------------------------------
if (-not $SkipTests) {
    Invoke-Step 'cargo test' 'cargo test --locked'
}
Invoke-Step 'cargo build --release' 'cargo build --release --locked'

# ---------------------------------------------------------------------------------------
# 7. Artifact
# ---------------------------------------------------------------------------------------
$exe = Join-Path $Root 'target\release\qr-reader-rs.exe'
$distDir = Join-Path $Root 'dist'
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$distExe = Join-Path $distDir 'qr-reader-rs.exe'
Copy-Item -LiteralPath $exe -Destination $distExe -Force
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $distExe).Hash
Write-Host "`n建置完成：" -ForegroundColor Green
Write-Host "  執行檔：$distExe" -ForegroundColor Green
Write-Host "  SHA-256：$hash" -ForegroundColor Green
Write-Log "ARTIFACT: $distExe"
Write-Log "SHA256: $hash"
Write-Log 'BUILD OK'

if ($Run) {
    Write-Host '==> 啟動 QR Reader RS' -ForegroundColor Cyan
    Start-Process -FilePath $distExe
}
