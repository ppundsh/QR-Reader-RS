# dev-standards-template: release.config.psd1 v1
# 專案發行設定（docs/release-standard.md §5.1）。由 ds release init 產生，各欄位依專案填寫。
@{
    Repo              = 'ppundsh/QR-Reader-RS'
    AppName           = 'QR Reader RS'
    Type              = 'B'
    AssetBase         = 'qr-reader-rs'
    ApprovalNamespace = 'qr-reader-rs-release'
    # GitHub 的 About（§5.3）
    Description       = 'Offline QR code reader for Windows: look through a transparent window to decode, with homoglyph / phishing URL warnings and auto-wiped clipboard. Rust + Win32.'
    Topics            = @(
        'clipboard', 'desktop-app', 'direct2d', 'gpl-3', 'homoglyph', 'idn-homograph', 'offline', 'phishing-detection',
        'privacy', 'punycode', 'qr-code', 'qr-reader', 'qrcode-decoder', 'qrcode-scanner', 'rust', 'sbom', 'security',
        'totp', 'win32', 'windows'
    )
    # sbom.cdx.json 含有程式版本，必須與 Cargo.toml 一起更新，否則 CI 的 SBOM 一致性檢查會失敗。
    VersionFiles      = @(
        @{ Path = 'Cargo.toml'; Regex = '(?m)^\[package\][^\[]*?^version\s*=\s*"([^"]+)"' }
        @{ Path = 'sbom.cdx.json'; Regex = '"name":\s*"qr-reader-rs",\s*"version":\s*"([^"]+)"' }
    )
}
