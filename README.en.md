# QR Reader RS

[繁體中文](README.md) | **English**

[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE) ![Platform: Windows](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4) ![Rust](https://img.shields.io/badge/Rust-MSVC-orange)

An offline QR code reader for Windows, written in Rust. The middle of the window is a **truly transparent, click-through scan area**: move the window so a QR code shows through it and the result appears below. Spoofed URLs, look-alike characters and other tricks are flagged with a red frame and an explanation.

<table>
  <tr>
    <td><img src="docs/preview-scan.en.png" width="360" alt="Scanning a spoofed URL"></td>
    <td><img src="docs/preview-help.en.png" width="360" alt="Help and component list (SBOM)"></td>
  </tr>
  <tr>
    <td align="center">Spoofed URL detected (dark theme)</td>
    <td align="center">Help &amp; SBOM panel (light theme)</td>
  </tr>
</table>

> The images are **design previews** rendered from the app's layout, colours and texts. Real screenshots are impossible on purpose: the window excludes itself from screen capture so decoded secrets cannot be recorded (see [Security](#security)).

## Download

Get `qr-reader-rs-<version>-windows-x64.exe` from [Releases](https://github.com/ppundsh/QR-Reader-RS/releases) – a single portable executable, no installer. Each release also contains:

- `SHA256SUMS.txt` and **`SHA256SUMS.txt.asc`**: checksums signed by the maintainer's YubiKey (OpenPGP)
- `qr-reader-rs-<version>-source.zip`: the corresponding source (GPL-3.0)
- the CycloneDX SBOM, the third-party notices `THIRD-PARTY-LICENSES.txt` and a GitHub build provenance attestation

```powershell
Invoke-WebRequest https://github.com/ppundsh.gpg -OutFile owner.gpg; gpg --import owner.gpg
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt                               # checksums approved by the maintainer
Get-FileHash .\qr-reader-rs-<version>-windows-x64.exe -Algorithm SHA256         # compare with SHA256SUMS.txt
gh attestation verify .\qr-reader-rs-<version>-windows-x64.exe -R ppundsh/QR-Reader-RS   # built by this repo's Actions
```

The app is fully offline and has no auto-updater; check Releases for new versions.

## Features

| | |
|---|---|
| Transparent scan area | A hole cut out of the window region – really see-through and click-through. A background thread decodes what is under it every ~160 ms (normal and inverted QR codes). |
| Frosted window | The screen *behind* the window is captured (the window itself is excluded), downscaled, blurred and tinted, and drawn only outside the scan area. DWM Acrylic is not used because it ignores window regions and would frost the scan area too. Falls back to a solid background before Windows 10 2004. Follows the system light/dark theme. |
| Copy all | Copy icon or `Ctrl+C` |
| Copy secret only | Key icon (`Ctrl+Shift+C`), shown when the content has `secret=`: copies only the value between `secret=` and `&`. `%XX` is decoded; `?secret=` / `&secret=` win over e.g. `client_secret=`. |
| Clear result | Trash icon or `Delete`; also wipes the clipboard if it still holds what was copied. |
| OCR base64 | Scanner icon in the title bar: one offline text recognition pass (built-in Windows OCR) over the scan area, decoded as base64 as a whole (spaces and line breaks ignored). Easily confused characters (`0/O/o`, `1/l/I/i`, `5/S/s`, `8/B`, `2/Z/z`, `6/G`, `9/g/q`, `+/t`, `//l/I`) are swapped automatically, fewest substitutions first, up to 4096 variants or 1 s; `›` switches between several readable readings. |
| Paste base64 | Paste icon in the title bar: reads the clipboard text once and decodes it as a whole (no character swapping), 16 KB max. |
| Non-text results | Data that is not UTF-8 text (or contains control characters) is not shown, only its size and “unverified”; the disk icon saves it through the system “Save as” dialog, with no default name or extension. |
| Clipboard wipe | Cleared after 30 s – only if it still contains our content. |
| Secret auto-clear | `otpauth://` or `secret=` content disappears from the screen and memory after 30 s; copying restarts the countdown in sync with the clipboard. |
| Help & SBOM | `?` or `F1`. The scan area closes and the panel uses the whole window: usage notes, this project's license (full GPL-3.0 text), the full component list and all third-party license texts. The scrollbar can be dragged. |
| Pin | Always on top by default; toggle with the pin button. |
| Language | Follows the Windows display language: Traditional Chinese for any Chinese locale, English otherwise. |
| Window size | Minimum 220 × 440 DIP; caption buttons and labels compact on narrow windows. |

## Security

**URL spoofing detection** (red frame, suspicious characters highlighted):

- Homoglyphs: Cyrillic / Greek / Armenian letters, accented Latin (`é` → `e`), full-width forms, `ℓ`, `ı` … each listed with its code point and the ASCII letter it imitates
- Mixed scripts inside one domain label
- Punycode `xn--` labels decoded to show the real glyphs
- `https://google.com@evil.com` style user-info spoofing (names the real host)
- Decimal / hex / octal IPs, back-slashes, fake separators (`。` `∕`), `%`-encoded hosts, unusual ports, plain `http://`
- Dangerous schemes: `javascript:`, `vbscript:`, `data:`, `file:`, UNC `\\server`, `ms-msdt:` and other `ms-*`, `search-ms:` …, including `java\tscript:` and full-width scheme names
- URLs embedded in plain text are checked too

**Injection and other attacks**

- Nothing is ever opened or executed – the content is only displayed
- Invisible characters, bidi overrides (U+202E, “Trojan Source”) and Unicode tag characters (“ASCII smuggling”, hidden text is revealed) are shown as `⟦U+XXXX⟧` and **removed when copying**
- Content that looks like a shell command (`powershell`, `| iex`, `mshta`, `curl | sh` …) triggers a warning not to paste it into a terminal (ClickFix scams)
- Clipboard data is marked to stay out of Win+V history, cloud clipboard and clipboard monitors; the wipe uses the clipboard sequence number so it never deletes something you copied later
- Decoded strings are overwritten with zeros before being freed (clear, secret expiry, exit); the scanner thread keeps only a hash of the last code
- `WDA_EXCLUDEFROMCAPTURE`: screenshots, recordings and remote viewers cannot see the window
- Pure-Rust decoder (`rqrr`) wrapped in `catch_unwind`; payload capped at 8 KB, display at 8 000 characters
- base64: strict decoding (standard alphabet, canonical form only), input capped at 16 KB; character swapping is limited in count and time and keeps at most 64 text readings; decoded text goes through the same security analysis as QR content
- The clipboard is read only when Paste is clicked, once, and never monitored; OCR text, clipboard text and decoded data are overwritten with zeros after use
- DLL hijacking: `d2d1.dll` / `dwrite.dll` are loaded explicitly from System32; everything else is a KnownDLL; `SetDefaultDllDirectories(System32)`, current directory removed from the search path
- Process mitigations: no remote / low-integrity images, prefer System32, legacy extension points (AppInit_DLLs …) disabled, terminate on heap corruption
- Build: ASLR, high-entropy ASLR, DEP, Control Flow Guard (MSVC), static CRT
- Fully offline: no networking code and no networking dependencies

## Build

Double-click **`build.cmd`**. It runs `scripts\build-windows.ps1`, which:

1. checks Rust and the MSVC Build Tools (switches to `stable-x86_64-pc-windows-msvc` for this build if the default toolchain is not MSVC)
2. creates `.cargo\config.toml` from `cargo-config.toml` (Control Flow Guard, static CRT) if missing
3. regenerates the SBOM from `cargo tree`: `sbom.tsv` (embedded in the exe, shown in the help panel) and `sbom.cdx.json` (CycloneDX 1.5 for vulnerability scanners), and collects the license files of every component linked into the exe (plus the Rust standard library) via `cargo metadata` into `THIRD-PARTY-LICENSES.txt` (also embedded) – files are only rewritten when they change
4. runs `cargo deny check` (rules in `deny.toml`): RustSec advisories, a license allow-list compatible with GPL-3.0, no network/TLS crates, crates.io as the only source. Skipped with a hint when cargo-deny is not installed; CI always runs it and no release is built while it fails
5. runs `cargo test` (including an SBOM ↔ `Cargo.lock` consistency check), then `cargo build --release`
6. copies the result to `dist\qr-reader-rs.exe` and prints its SHA-256; the full log goes to `checks.log`

| Option | |
|---|---|
| `-InstallMissing` | install missing Rust / VS 2022 Build Tools with winget, and cargo-deny |
| `-Run` | start the app after building |
| `-SkipTests` | skip `cargo test` |
| `-SkipDeny` | skip `cargo deny check` (e.g. offline) |

Manual build: `cargo build --release` (needs the MSVC toolchain and Build Tools with “Desktop development with C++”).

## Versioning & releases

[Semantic Versioning](https://semver.org); `Cargo.toml` is the only place the version lives – `build.rs` fills it into the exe's version info and manifest (`app.rc` / `app.manifest` are templates). Same release standard as cbxshell-rs (signed tag → draft → YubiKey approval):

1. **`release.cmd patch`** (bumps the last number; also `minor`, `major` or an explicit `0.2.0`; `-Force` overwrites an existing tag; refuses to run with uncommitted changes): sets the version in `Cargo.toml` / `Cargo.lock` → runs `build-windows.ps1` (SBOM, notices, tests, build; nothing is committed if it fails) → signed commit `chore(release): v0.2.0` and **YubiKey-signed tag** `v0.2.0` → push.
2. [`.github/workflows/release.yml`](.github/workflows/release.yml) refuses tags not signed by a key in [`assets/release-approvers.pub`](assets/release-approvers.pub), checks the tag matches `Cargo.toml`, runs the same build script, verifies the committed SBOM/notices are current and creates a **draft** release (exe, source zip, `SHA256SUMS.txt`, SBOM, notices, provenance attestation). Users cannot see drafts.
3. **`powershell -File scripts\approve-release.ps1 -Tag v0.2.0`** verifies the tag signature locally, downloads the draft and checks the exe's SHA-256; after you type `yes` it signs `SHA256SUMS.txt` with the YubiKey (uploads `SHA256SUMS.txt.asc`) and publishes the release.

Project-specific values (repo, asset name, version location) live in `release.config.psd1`. [`.github/workflows/ci.yml`](.github/workflows/ci.yml) builds, tests and runs clippy on every push to `main` and on pull requests.

## Signing (YubiKey OpenPGP)

Same as cbxshell-rs: the existing GnuPG key on the YubiKey's OpenPGP card is used (no key is created or modified). One-time setup:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup-gpg-signing.ps1          # this repository only
powershell -ExecutionPolicy Bypass -File scripts\setup-gpg-signing.ps1 -Global  # all repositories
```

It finds Gpg4win's `gpg.exe` and the key in the YubiKey's signature slot; signs every commit and tag (`gpg.format=openpgp`); enables `.githooks/pre-push` (refuses commits/tags not signed by this key; commits on `feature/`, `fix/` and `hotfix/` work branches are not checked, tags always are; `git push --no-verify` in an emergency); and makes a test signature. Consider `ykman openpgp keys set-touch sig on` so every signature needs a touch.

## Requirements

Windows 10 1809 or later. The frosted background and capture exclusion need Windows 10 2004 or later (any Windows 11). OCR needs a language with optical character recognition installed (English preferred, otherwise the Windows user languages).

## Project layout

```
assets/app.ico        application icon
app.rc                template: icon + version info (MinGW builds also embed the manifest here)
app.manifest          template: Per-Monitor-V2 DPI, asInvoker
release.cmd           release (scripts/release.ps1)
.github/workflows/    CI and release
sbom.tsv              component list (generated, embedded in the exe)
sbom.cdx.json         CycloneDX SBOM (generated)
deny.toml             cargo-deny rules (advisories, licenses, bans, sources)
THIRD-PARTY-LICENSES.txt  third-party license texts (generated, embedded in the exe)
licenses/rust-std/    Rust standard library license (input for the file above)
.githooks/pre-push    refuses unsigned commits/tags (work-branch commits exempt)
assets/release-approvers.pub  YubiKey keys allowed to approve releases
release.config.psd1   release settings (repo, asset name, version location)
src/analysis.rs       content security analysis (platform independent, unit tested)
src/confusables.rs    look-alike character table
src/punycode.rs       RFC 3492 decoder
src/decode.rs         QR decoding (rqrr)
src/b64.rs            base64 decoding, OCR confusable swapping, text check
src/sbom.rs           SBOM parsing + consistency test
src/i18n.rs           language selection (Traditional Chinese / English)
src/win/mod.rs        window, Direct2D drawing, input
src/win/capture.rs    scanner thread (captures behind the window: decoding + blurred background)
src/win/clipboard.rs  clipboard (write, 30 s wipe, read on paste)
src/win/ocr.rs        offline OCR (Windows.Media.Ocr)
src/win/save.rs       save-as dialog
src/win/hardening.rs  process hardening
src/win/sys.rs        loading DLLs from System32
scripts/              build, release, approval and YubiKey signing scripts; run-checks.ps1 is the dev-standards full check
.dev-standards.json   dev-standards project settings
docs/                 README previews
```

## License

**GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** – see [LICENSE](LICENSE). This program comes with NO WARRANTY.

Third-party components are listed in [`sbom.tsv`](sbom.tsv) / [`sbom.cdx.json`](sbom.cdx.json) and their license texts are in [`THIRD-PARTY-LICENSES.txt`](THIRD-PARTY-LICENSES.txt) (all GPLv3-compatible: MIT / Apache-2.0 / Zlib / ISC / Unicode-3.0); both are also embedded in the app's help panel.
