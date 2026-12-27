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

> The images are **design previews** drawn by the app's own painting code over a sample screen. Real screenshots are impossible on purpose: the window excludes itself from screen capture so decoded secrets cannot be recorded (see [Security](#security)).

## Download

Get the single portable executable (no installer) from [Releases](https://github.com/ppundsh/QR-Reader-RS/releases).

The file is `qr-reader-rs-<version>-windows-x64-portable.exe`. Each release also contains:

- `SHA256SUMS.txt`: SHA-256 of every asset
- `SHA256SUMS.txt.sig`: minisign signature made by CI; the public key is `assets/updater.pub`
- `SHA256SUMS.txt.asc`: signature of the maintainer's YubiKey (OpenPGP); the key fingerprint is `285277E73AC252D94DEC0E56411F3603EC032043`
- `qr-reader-rs-<version>-source.zip`: the corresponding source (GPL-3.0), including `LICENSE` and `THIRD-PARTY-LICENSES.txt`
- `qr-reader-rs-<version>-sbom.cdx.json`: CycloneDX SBOM

The executable, the source, the SBOM and `SHA256SUMS.txt` have a GitHub build provenance attestation. Put the downloaded files in one folder and run there:

```powershell
# 1. SHA256SUMS.txt was approved by the maintainer
Invoke-WebRequest https://github.com/ppundsh.gpg -OutFile owner.gpg; gpg --import owner.gpg
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
# 2. SHA256SUMS.txt was signed by CI (rsign: cargo install rsign2 --version 0.7.0 --locked)
Invoke-WebRequest https://raw.githubusercontent.com/ppundsh/QR-Reader-RS/main/assets/updater.pub -OutFile updater.pub
rsign verify -p updater.pub -x SHA256SUMS.txt.sig SHA256SUMS.txt
# 3. the hash of the executable is the one in SHA256SUMS.txt
Get-FileHash .\qr-reader-rs-<version>-windows-x64-portable.exe -Algorithm SHA256
# 4. the executable was built by this repository's GitHub Actions
gh attestation verify .\qr-reader-rs-<version>-windows-x64-portable.exe -R ppundsh/QR-Reader-RS
```

v0.1.1 and earlier have other file names and no minisign signature; verify them with the steps on the release page of that version.

The app is fully offline and has no auto-updater; check Releases for new versions.

## Features

| | |
|---|---|
| Transparent scan area | A hole cut out of the window region – really see-through and click-through. A background thread decodes what is under it every ~160 ms (normal and inverted QR codes). |
| Frosted window | The screen *behind* the window is captured (the window itself is excluded), downscaled, blurred and tinted, and drawn only outside the scan area. DWM Acrylic is not used because it ignores window regions and would frost the scan area too. Falls back to a solid background before Windows 10 2004. Follows the system light/dark theme. |
| Copy all | Copy icon or `Ctrl+C` |
| Copy secret only | Key icon (`Ctrl+Shift+C`), shown when the content has `secret=`: copies only the value between `secret=` and `&`. `%XX` is decoded; `?secret=` / `&secret=` win over e.g. `client_secret=`. Not offered when the decoded value contains control characters or white space. |
| Clear result | Trash icon or `Delete`; also wipes the clipboard if it still holds what was copied. |
| OCR base64 | Scanner icon in the title bar or `Ctrl+R`: one offline text recognition pass (built-in Windows OCR) over the scan area, decoded as base64 as a whole (spaces and line breaks ignored). Easily confused characters (`0/O/o`, `1/l/I/i`, `5/S/s`, `8/B`, `2/Z/z`, `6/G`, `9/g/q`, `+/t`, `//l/I`) are swapped automatically, fewest substitutions first, up to 4096 variants or 1 s; `›` or `Ctrl+N` switches between several readable readings. |
| Paste base64 | Paste icon in the title bar or `Ctrl+V`: reads the clipboard text once and decodes it as a whole (no character swapping), 16 KB max. |
| Non-text results | Data that is not UTF-8 text (or contains control characters) is not shown, only its size and “unverified”; the disk icon or `Ctrl+S` saves it through the system “Save as” dialog, with no default name or extension. |
| Clipboard wipe | Cleared after 30 s – only if it still contains our content. |
| Secret auto-clear | `otpauth://` or `secret=` content disappears from the screen and memory after 30 s; copying restarts the countdown in sync with the clipboard. |
| Help & SBOM | `?` or `F1`. The scan area closes and the panel uses the whole window: usage notes, this project's license (GPL-3.0 notice with a link to the full text), the full component list and all third-party license texts. The scrollbar can be dragged. |
| Pin | Always on top by default; toggle with the pin icon or `Ctrl+T`. |
| Scrolling | Mouse wheel, scrollbar, or `↑` / `↓` (one line) and `PageUp` / `PageDown` (one page): the help while it is open, otherwise the result. |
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
- URLs embedded in plain text, contact cards, calendar events, SMS and other content are checked too; the parameters of SMS, e-mail, payment and similar URIs are %-decoded once first; a URL inside the path or parameters of another web URL is not checked separately
- Chinese, Japanese or Korean text directly after a domain (such as `https://example.com，歡迎`) counts as plain text if no cut at any punctuation, or where such text meets Latin letters, gives another host that can exist. A dot followed by a Latin word (such as `。Welcome`) or by an existing CJK top-level domain (such as `。公司`) is reported as dangerous. After a CJK full stop (`。` or `｡`), `。公司地址` and a few common words (LINE, Wi-Fi, USB, OK, FAX, Thanks) count as text, and any other Latin word that starts a sentence after CJK text and runs into CJK text (such as `，歡迎。Email請洽客服`) is a caution that names the word. After any other dot, the same text (such as `.公司地址` or `.cc謝謝`) is reported as dangerous; a dot after Korean text is treated like a full stop if Hangul or a Latin word follows, except for the common words
- A URL without a path, followed directly by text that contains “@” (such as an e-mail address or a social media account) without a space, is reported as dangerous because of the “@”: a browser takes everything before it as a user name

**Injection and other attacks**

- Nothing is ever opened or executed – the content is only displayed
- Invisible characters, bidi overrides (U+202E, “Trojan Source”), Unicode tag characters (“ASCII smuggling”, hidden text is revealed) and variation selectors that do not belong to an emoji are shown as `⟦U+XXXX⟧` and **removed when copying**
- Content that looks like a shell command (`powershell`, `| iex`, `mshta`, `curl | sh` …) triggers a warning not to paste it into a terminal (ClickFix scams)
- Clipboard data is marked to stay out of Win+V history, cloud clipboard and clipboard monitors; the wipe uses the clipboard sequence number so it never deletes something you copied later
- Decoded strings are overwritten with zeros before being freed (clear, secret expiry, exit); the scanner thread keeps only a hash of the last code
- Exception: the internal buffers of Windows OCR and of the QR decoder (`rqrr`) cannot be overwritten by this program
- `WDA_EXCLUDEFROMCAPTURE`: screenshots, recordings and remote viewers cannot see the window
- Pure-Rust decoder (`rqrr`) wrapped in `catch_unwind`; payload capped at 8 KB, display at 8 000 characters
- base64: strict decoding (standard alphabet, canonical form only), input capped at 16 KB; character swapping is limited in count and time and keeps at most 64 text readings; decoded text goes through the same security analysis as QR content
- The clipboard is read only on Paste, once, and never monitored; OCR text, clipboard text and decoded data are overwritten with zeros after use
- DLL hijacking: imported DLLs are restricted to System32 by the linker option DependentLoadFlags `0x800`; `d2d1.dll` / `dwrite.dll` are loaded explicitly from System32; `SetDefaultDllDirectories(System32)`, current directory removed from the search path
- Process mitigations: no remote / low-integrity images, prefer System32, legacy extension points (AppInit_DLLs …) disabled, terminate on heap corruption
- Build: ASLR, high-entropy ASLR, DEP, Control Flow Guard (MSVC), static CRT
- Fully offline: no networking code and no networking dependencies

## Build

Double-click **`build.cmd`**. It runs `scripts\build-windows.ps1`, which:

1. checks Rust and the MSVC Build Tools (switches to `stable-x86_64-pc-windows-msvc` for this build if the default toolchain is not MSVC)
2. creates `.cargo\config.toml` from `cargo-config.toml` (Control Flow Guard, static CRT, DLLs from System32 only) if missing; stops with instructions if the existing file differs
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

[Semantic Versioning](https://semver.org). The version is defined in `Cargo.toml`; `build.rs` fills it into the exe's version info and manifest (`app.rc` / `app.manifest` are templates), and the copies in `Cargo.lock` and `sbom.cdx.json` are updated with it.

Release process:

1. The maintainer pushes a public commit and a tag `vX.Y.Z`, both signed with the YubiKey.
2. [`.github/workflows/release.yml`](.github/workflows/release.yml) runs four stages and creates a **draft** release, which users cannot see:
   - **build**: checks that the tag is signed by a key in [`assets/release-approvers.pub`](assets/release-approvers.pub) and that the versions match; runs cargo-deny, the tests and the build; checks that the SBOM and notices are current and that the executable has its hardening flags. No key is available in this stage.
   - **sign**: after the maintainer's approval on GitHub, signs `SHA256SUMS.txt` with minisign. The private key is used only here, and no project code runs in this stage.
   - **attest**: creates the build provenance attestation.
   - **publish**: verifies the signature with `assets/updater.pub`, then creates the draft.
3. The maintainer verifies the signature, the SHA-256 values and the provenance of the draft locally, signs `SHA256SUMS.txt` with the YubiKey and publishes the release.

This process is used from v0.2.0 on.

The release settings are in `release.config.psd1`. [`.github/workflows/ci.yml`](.github/workflows/ci.yml) builds, tests and runs clippy on every push to `main` and on pull requests.

## Signing

| Key | Location | Purpose |
|---|---|---|
| OpenPGP (Ed25519) | the maintainer's YubiKey | public commits, `v*` tags, release approval (`SHA256SUMS.txt.asc`) |
| minisign (Ed25519) | secret of the GitHub Environment `release` | CI signature of `SHA256SUMS.txt` (`SHA256SUMS.txt.sig`) |

Commits on the public `main` and `v*` tags must be signed by a key in `assets/release-approvers.pub`; `.githooks/pre-push` checks this. Day-to-day commits are neither signed nor pushed. Requiring a touch for the YubiKey's signature slot is recommended: `ykman openpgp keys set-touch sig on`.

## Requirements

Windows 10 1809 or later. The frosted background and capture exclusion need Windows 10 2004 or later (any Windows 11). OCR needs a language with optical character recognition installed (English preferred, otherwise the Windows user languages).

## Project layout

```
assets/app.ico        application icon
app.rc                template: icon + version info (MinGW builds also embed the manifest here)
app.manifest          template: Per-Monitor-V2 DPI, asInvoker
.github/workflows/    CI and release
sbom.tsv              component list (generated, embedded in the exe)
sbom.cdx.json         CycloneDX SBOM (generated)
deny.toml             cargo-deny rules (advisories, licenses, bans, sources)
THIRD-PARTY-LICENSES.txt  third-party license texts (generated, embedded in the exe)
licenses/rust-std/    Rust standard library license (input for the file above)
.githooks/            commit message format, secret scan, push rules
assets/release-approvers.pub  YubiKey keys allowed to approve releases
assets/updater.pub    minisign public key, verifies SHA256SUMS.txt.sig
release.config.psd1   release settings (repo, asset names, version locations)
src/analysis.rs       content security analysis (platform independent, unit tested)
src/confusables.rs    look-alike character table
src/punycode.rs       RFC 3492 decoder
src/decode.rs         QR decoding (rqrr)
src/b64.rs            base64 decoding, OCR confusable swapping, text check
src/sbom.rs           SBOM parsing + consistency test
src/i18n.rs           language selection (Traditional Chinese / English)
src/win/mod.rs        window, Direct2D drawing, input
src/win/status.rs     texts of the status row and notices
src/win/capture.rs    scanner thread (captures behind the window: decoding + blurred background)
src/win/clipboard.rs  clipboard (write, 30 s wipe, read on paste)
src/win/ocr.rs        offline OCR (Windows.Media.Ocr)
src/win/save.rs       save-as dialog
src/win/hardening.rs  process hardening
src/win/sys.rs        loading DLLs from System32
src/win/testing.rs    tests only: test setup without a visible window
src/win/render_tests.rs  tests only: draws the README previews and review images of every state
scripts/              build-windows.ps1: build; release-manifest.ps1: release assets and checksums; verify-exe.ps1: hardening check of the executable, tested by test-verify-exe.ps1; run-checks.ps1: full check
.dev-standards.json   dev-standards project settings
docs/                 README previews; docs/releases/ holds the release records
```

## License

**GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** – see [LICENSE](LICENSE). This program comes with NO WARRANTY.

Third-party components are listed in [`sbom.tsv`](sbom.tsv) / [`sbom.cdx.json`](sbom.cdx.json) and their license texts are in [`THIRD-PARTY-LICENSES.txt`](THIRD-PARTY-LICENSES.txt) (all GPLv3-compatible: MIT / Apache-2.0 / Zlib / ISC / Unicode-3.0); both are also embedded in the app's help panel.
