# Full check used by dev-standards (`ds check`). Output goes to checks.log (gitignored).
# Exit code 0 only when every step passes; dev-standards gates rely on that.
# docs: secret scan only; core: plus clippy and tests; full: plus cargo-deny and the test of verify-exe.ps1.
# No `cargo fmt --check`: the existing code base is not rustfmt-formatted.
param([ValidateSet('docs', 'core', 'full')][string]$Scope = 'full')
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$log = Join-Path $root 'checks.log'
'' | Out-File -FilePath $log -Encoding utf8
$steps = @(@{ Name = 'gitleaks'; Cmd = 'gitleaks git --redact --no-banner' })
if ($Scope -ne 'docs') {
    $steps += @{ Name = 'cargo clippy'; Cmd = 'cargo clippy --all-targets --locked -- -D warnings' }
    $steps += @{ Name = 'cargo test'; Cmd = 'cargo test --locked' }
}
if ($Scope -eq 'full') {
    $steps += @{ Name = 'cargo deny'; Cmd = 'cargo deny --locked check' }
    $steps += @{ Name = 'verify-exe test'; Cmd = 'powershell -NoProfile -ExecutionPolicy Bypass -File scripts\test-verify-exe.ps1' }
}
$failed = @()
foreach ($s in $steps) {
    Write-Host "==> $($s.Name)"
    "==> $($s.Name)" | Out-File -FilePath $log -Append -Encoding utf8
    $output = cmd /c "$($s.Cmd) 2>&1"
    $code = $LASTEXITCODE
    $output | Out-File -FilePath $log -Append -Encoding utf8
    $output | Select-String -Pattern '^(error|warning)' | Select-Object -First 20 | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow }
    if ($code -ne 0) { $failed += $s.Name; Write-Host '    FAILED' -ForegroundColor Red } else { Write-Host '    ok' -ForegroundColor Green }
}
if ($failed.Count -gt 0) { Write-Host "Failed: $($failed -join ', ') (see checks.log)" -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed.' -ForegroundColor Green
exit 0
