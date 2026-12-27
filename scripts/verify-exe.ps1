#Requires -Version 5.1
<#
.SYNOPSIS
    檢查要發行的執行檔：編譯強化選項與個人路徑。
    Checks the executable to be released: hardening flags and personal paths.

.DESCRIPTION
    Fails unless the file is an x64 PE file, has ASLR, high-entropy ASLR, DEP and Control Flow Guard, loads the
    DLLs it depends on from System32 only (DependentLoadFlags 0x800), imports no dynamic C runtime (static CRT),
    and holds no user profile path (ASCII or UTF-16LE): \Users\<name>\
    with or without a drive, or a folder named like the current user. What was found is not printed.
    Used by .github/workflows/release.yml after the build with --remap-path-prefix.

.EXAMPLE
    .\scripts\verify-exe.ps1 -Path dist\portable.exe
#>
param([Parameter(Mandatory = $true)][string]$Path)

$ErrorActionPreference = 'Stop'
$bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).ProviderPath)
if ($bytes.Length -lt 0x100 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw "$Path is not a PE file" }
$pe = [BitConverter]::ToInt32($bytes, 0x3C)
if ($pe -lt 0 -or $pe + 0x60 -gt $bytes.Length -or [BitConverter]::ToUInt32($bytes, $pe) -ne 0x4550) { throw "$Path is not a PE file" }
if ([BitConverter]::ToUInt16($bytes, $pe + 4) -ne 0x8664) { throw "$Path is not built for x64" }
if ([BitConverter]::ToUInt16($bytes, $pe + 24) -ne 0x20B) { throw "$Path is not a 64-bit executable" }

$flags = [BitConverter]::ToUInt16($bytes, $pe + 24 + 70)   # DllCharacteristics
$required = [ordered]@{
    'high-entropy ASLR' = 0x0020; 'ASLR' = 0x0040; 'DEP' = 0x0100; 'Control Flow Guard' = 0x4000
}
$missing = @($required.Keys | Where-Object { -not ($flags -band $required[$_]) })
if ($missing.Count) { throw "$Path was built without: $($missing -join ', ')" }

# DependentLoadFlags of the load config directory, or -1 when the file does not hold the field.
# Offsets are untrusted: 64-bit arithmetic, and every read is checked against the file length.
function Get-DependentLoadFlags([byte[]]$b, [long]$optional) {
    if ($optional + 200 -gt $b.Length -or [BitConverter]::ToUInt32($b, $optional + 108) -le 10) { return -1 }
    [long]$rva = [BitConverter]::ToUInt32($b, $optional + 112 + 10 * 8)
    if ($rva -eq 0) { return -1 }
    [long]$table = $optional + [BitConverter]::ToUInt16($b, $optional - 4)
    $count = [BitConverter]::ToUInt16($b, $optional - 18)
    for ($i = 0; $i -lt $count; $i++) {
        [long]$section = $table + 40 * $i
        if ($section + 40 -gt $b.Length) { return -1 }
        [long]$start = [BitConverter]::ToUInt32($b, $section + 12)
        [long]$rawSize = [BitConverter]::ToUInt32($b, $section + 16)
        # the field is at offset 78 and has 2 bytes
        if ($rva -lt $start -or $rva + 80 -gt $start + $rawSize) { continue }
        [long]$config = [BitConverter]::ToUInt32($b, $section + 20) + $rva - $start
        if ($config + 80 -gt $b.Length -or [BitConverter]::ToUInt32($b, $config) -lt 80) { return -1 }
        return [int][BitConverter]::ToUInt16($b, $config + 78)
    }
    return -1
}
$loadFlags = Get-DependentLoadFlags $bytes ($pe + 24)
if ($loadFlags -ne 0x800) {
    $found = if ($loadFlags -lt 0) { 'none' } else { '0x{0:X}' -f $loadFlags }
    throw "$Path has DependentLoadFlags $found; link it with /DEPENDENTLOADFLAG:0x800 (System32 only)"
}

$ascii = [Text.Encoding]::GetEncoding(28591).GetString($bytes)
if ($ascii -match '(?i)(vcruntime|msvcp|ucrtbase)[0-9_a-z]*\.dll|api-ms-win-crt-') {
    throw "$Path refers to a dynamic C runtime ($($Matches[0])); the CRT must be static"
}

$patterns = @('[a-z]:[\\/]+users[\\/]', '[\\/]users[\\/]+[^\\/:*?"<>|\x00-\x1F]{1,64}[\\/]')
# Only as a whole folder name, and not when very short: the name may be a common word.
if ("$env:USERNAME".Length -ge 3) { $patterns += '[\\/]' + [regex]::Escape($env:USERNAME) + '[\\/]' }
$personal = '(?i)' + ($patterns -join '|')
# UTF-16LE text can start at an even or an odd offset.
$texts = @($ascii, [Text.Encoding]::Unicode.GetString($bytes), [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1))
foreach ($text in $texts) {
    if ($text -match $personal) { throw "$Path contains a user profile path; build it with --remap-path-prefix" }
}
Write-Host "$Path`: hardening flags present, DLLs from System32 only, static CRT, no user profile path"
