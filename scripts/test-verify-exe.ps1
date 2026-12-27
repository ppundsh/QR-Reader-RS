#Requires -Version 5.1
<#
.SYNOPSIS
    以合成的最小 PE 檔測試 verify-exe.ps1。
    Tests verify-exe.ps1 with minimal synthetic PE files.

.DESCRIPTION
    Builds nothing and needs no executable. Exit code 0 only when every case behaves as expected.
    Runs in Windows PowerShell 5.1 and pwsh; part of scripts/run-checks.ps1 -Scope full.
#>
$ErrorActionPreference = 'Stop'
$verify = Join-Path $PSScriptRoot 'verify-exe.ps1'
$file = [IO.Path]::GetTempFileName()
$userName = $env:USERNAME

# The header fields that verify-exe.ps1 reads, at their real offsets, followed by the given bytes.
# One section holds the load config directory: file offset 0x1B0, mapped at RVA 0x1000.
function New-Pe([int]$Machine = 0x8664, [int]$Magic = 0x20B, [int]$Flags = 0x4160, [int]$PeOffset = 0x80, [byte[]]$Tail = @(),
    [int]$LoadFlags = 0x800, [int]$Sections = 1, [int]$OptionalSize = 0xF0, [uint32]$Directories = 16,
    [uint32]$ConfigRva = 0x1000, [uint32]$ConfigSize = 0x50, [uint32]$RawSize = 0x50, [uint32]$RawOffset = 0x1B0) {
    $b = New-Object byte[] 0x200
    $b[0] = 0x4D; $b[1] = 0x5A
    [BitConverter]::GetBytes($PeOffset).CopyTo($b, 0x3C)
    [BitConverter]::GetBytes([uint32]0x4550).CopyTo($b, 0x80)
    [BitConverter]::GetBytes([uint16]$Machine).CopyTo($b, 0x84)
    [BitConverter]::GetBytes([uint16]$Magic).CopyTo($b, 0x98)
    [BitConverter]::GetBytes([uint16]$Flags).CopyTo($b, 0x80 + 24 + 70)
    [BitConverter]::GetBytes([uint16]$Sections).CopyTo($b, 0x86)
    [BitConverter]::GetBytes([uint16]$OptionalSize).CopyTo($b, 0x94)
    [BitConverter]::GetBytes($Directories).CopyTo($b, 0x98 + 108)
    [BitConverter]::GetBytes($ConfigRva).CopyTo($b, 0x98 + 112 + 10 * 8)
    [BitConverter]::GetBytes([uint32]0x50).CopyTo($b, 0x98 + 112 + 10 * 8 + 4)
    [BitConverter]::GetBytes([uint32]0x50).CopyTo($b, 0x188 + 8)      # VirtualSize
    [BitConverter]::GetBytes([uint32]0x1000).CopyTo($b, 0x188 + 12)   # VirtualAddress
    [BitConverter]::GetBytes($RawSize).CopyTo($b, 0x188 + 16)
    [BitConverter]::GetBytes($RawOffset).CopyTo($b, 0x188 + 20)
    [BitConverter]::GetBytes($ConfigSize).CopyTo($b, 0x1B0)
    [BitConverter]::GetBytes([uint16]$LoadFlags).CopyTo($b, 0x1B0 + 78)
    return , [byte[]]($b + $Tail)
}
function Get-Ascii([string]$s) { return , [Text.Encoding]::ASCII.GetBytes($s) }
function Get-Utf16([string]$s, [switch]$Odd) {
    $b = [Text.Encoding]::Unicode.GetBytes($s)
    if ($Odd) { $b = [byte[]](, [byte]0x78 + $b) }
    return , [byte[]]$b
}

# Name, bytes, a part of the expected error ('' = the file must pass), and the user name
# (testuser01 when it is left out).
$path = 'user profile path'
$loadFlags = 'DependentLoadFlags'
$cases = @(
    @('valid', (New-Pe), ''),
    @('valid with harmless text', (New-Pe -Tail (Get-Ascii 'C:\Windows\System32\ all users / Users\ .\src\main.rs cargo\registry\src\ xtestuser01x')), ''),
    @('ARM64', (New-Pe -Machine 0xAA64), 'x64'),
    @('x86 machine', (New-Pe -Machine 0x014C), 'x64'),
    @('32-bit optional header', (New-Pe -Magic 0x10B), '64-bit'),
    @('no high-entropy ASLR', (New-Pe -Flags 0x4140), 'high-entropy ASLR'),
    @('no ASLR', (New-Pe -Flags 0x4120), 'without: ASLR'),
    @('no DEP', (New-Pe -Flags 0x4060), 'without: DEP'),
    @('no Control Flow Guard', (New-Pe -Flags 0x0160), 'without: Control Flow Guard'),
    @('no dependent load flags', (New-Pe -LoadFlags 0), $loadFlags),
    @('other dependent load flags', (New-Pe -LoadFlags 0x1000), $loadFlags),
    @('System32 and other folders', (New-Pe -LoadFlags 0xA00), $loadFlags),
    @('no load config directory', (New-Pe -ConfigRva 0), $loadFlags),
    @('too few data directories', (New-Pe -Directories 10), $loadFlags),
    @('no sections', (New-Pe -Sections 0), $loadFlags),
    @('section table beyond the end', (New-Pe -OptionalSize 0xFFFF), $loadFlags),
    @('load config outside every section', (New-Pe -ConfigRva 0x2000), $loadFlags),
    @('load config RVA at the maximum', (New-Pe -ConfigRva ([uint32]::MaxValue)), $loadFlags),
    @('load config too short for the flags', (New-Pe -ConfigSize 78), $loadFlags),
    @('load config cut by its section', (New-Pe -RawSize 0x4F), $loadFlags),
    @('load config beyond the end', (New-Pe -RawOffset 0x1F0), $loadFlags),
    @('section offset at the maximum', (New-Pe -RawOffset ([uint32]::MaxValue)), $loadFlags),
    @('vcruntime', (New-Pe -Tail (Get-Ascii 'VCRUNTIME140.dll')), 'dynamic C runtime'),
    @('universal CRT', (New-Pe -Tail (Get-Ascii 'api-ms-win-crt-heap-l1-1-0.dll')), 'dynamic C runtime'),
    @('path, ASCII', (New-Pe -Tail (Get-Ascii 'C:\Users\someone\x.rs')), $path),
    @('path, ASCII, slashes', (New-Pe -Tail (Get-Ascii 'c:/users/someone/x.rs')), $path),
    @('path, UTF-16LE, even offset', (New-Pe -Tail (Get-Utf16 'C:\Users\someone\x.rs')), $path),
    @('path, UTF-16LE, odd offset', (New-Pe -Tail (Get-Utf16 'C:\Users\someone\x.rs' -Odd)), $path),
    @('path without drive, ASCII', (New-Pe -Tail (Get-Ascii '\Users\someone\x.rs')), $path),
    @('path without drive, UTF-16LE, even offset', (New-Pe -Tail (Get-Utf16 '\Users\someone\x.rs')), $path),
    @('path without drive, UTF-16LE, odd offset', (New-Pe -Tail (Get-Utf16 '\Users\someone\x.rs' -Odd)), $path),
    @('user name as folder, ASCII', (New-Pe -Tail (Get-Ascii 'D:\home\TestUser01\x.rs')), $path),
    @('user name as folder, UTF-16LE', (New-Pe -Tail (Get-Utf16 'D:\home\testuser01\x.rs' -Odd)), $path),
    @('path that ends after the name', (New-Pe -Tail (Get-Ascii 'C:\Users\someone')), $path),
    @('no user name, web address', (New-Pe -Tail (Get-Ascii 'https://example.com/ab/x')), '', ''),
    @('short user name, web address', (New-Pe -Tail (Get-Ascii 'https://example.com/ab/x')), '', 'ab'),
    @('short user name as folder', (New-Pe -Tail (Get-Ascii 'D:\src\ab\x.rs')), '', 'ab'),
    @('shortest checked user name as folder', (New-Pe -Tail (Get-Ascii 'D:\src\abc\x.rs')), $path, 'abc'),
    @('empty file', [byte[]]@(), 'not a PE file'),
    @('too short', [byte[]](0x4D, 0x5A), 'not a PE file'),
    @('text', (Get-Ascii ('text ' * 200)), 'not a PE file'),
    @('PE offset beyond the end', (New-Pe -PeOffset 0x1F0), 'not a PE file'),
    @('PE offset negative', (New-Pe -PeOffset -1), 'not a PE file'),
    @('PE offset at the maximum', (New-Pe -PeOffset ([int]::MaxValue)), 'not a PE file'),
    @('no PE signature', (New-Pe -PeOffset 0x100), 'not a PE file')
)

$failed = 0
try {
    foreach ($case in $cases) {
        $name, $bytes, $expected, $user = $case
        $env:USERNAME = if ($null -eq $user) { 'testuser01' } else { $user }
        [IO.File]::WriteAllBytes($file, $bytes)
        $message = ''
        try { & $verify -Path $file 6>$null } catch { $message = $_.Exception.Message }
        $ok = if ($expected -eq '') { $message -eq '' } else { $message.Contains($expected) }
        # The text that was found must not be repeated.
        if ($message -match 'someone|testuser01') { $ok = $false }
        if (-not $ok) { $failed++; Write-Host "FAILED: $name - expected '$expected', got '$message'" -ForegroundColor Red }
    }
} finally {
    $env:USERNAME = $userName
    [IO.File]::Delete($file)
}
Write-Host "verify-exe.ps1: $($cases.Count - $failed) of $($cases.Count) cases passed"
exit ([int]($failed -gt 0))
