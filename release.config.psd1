# release.config.psd1 — the only project-specific values of the shared release standard
# (same as cbxshell-rs). Read by scripts\approve-release.ps1.
@{
    # GitHub owner/repo that hosts the releases
    Repo        = 'ppundsh/QR-Reader-RS'
    # Release asset; {0} = version
    AssetFormat = 'qr-reader-rs-{0}-windows-x64.exe'
    # Where the version lives, and a regex whose first group captures it
    VersionFile  = 'Cargo.toml'
    VersionRegex = '(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"'
}
