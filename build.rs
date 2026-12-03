//! Build script:
//!  * toolchain info for the SBOM shown in the help panel,
//!  * app.manifest / app.rc are templates: the version comes from Cargo.toml
//!    (the single source of truth, bumped by scripts/release.ps1),
//!  * embeds icon + version info (+ manifest).
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=sbom.tsv");
    println!("cargo:rerun-if-changed=THIRD-PARTY-LICENSES.txt");
    println!("cargo:rerun-if-changed=LICENSE");

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let ver = std::process::Command::new(rustc)
        .arg("-V")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "rustc (unknown)".into());
    println!("cargo:rustc-env=QR_RUSTC_VERSION={ver}");
    println!("cargo:rustc-env=QR_TARGET={}", std::env::var("TARGET").unwrap_or_default());

    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os != "windows" {
        return;
    }
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    let v = |k: &str| std::env::var(k).unwrap_or_else(|_| "0".into());
    let (major, minor, patch) = (v("CARGO_PKG_VERSION_MAJOR"), v("CARGO_PKG_VERSION_MINOR"), v("CARGO_PKG_VERSION_PATCH"));
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let version4 = format!("{major}.{minor}.{patch}.0");

    let manifest = out.join("app.manifest");
    let text = std::fs::read_to_string(dir.join("app.manifest")).expect("app.manifest").replace("@VERSION4@", &version4);
    std::fs::write(&manifest, text).expect("write manifest");

    // Paths inside .rc string literals: escape back-slashes.
    let rc_path = |p: &Path| p.display().to_string().replace('\\', "\\\\");
    let rc = std::fs::read_to_string(dir.join("app.rc"))
        .expect("app.rc")
        .replace("@ICON@", &rc_path(&dir.join("assets").join("app.ico")))
        .replace("@MANIFEST@", &rc_path(&manifest))
        .replace("@VERSION_COMMA@", &format!("{major},{minor},{patch},0"))
        .replace("@VERSION@", &version);
    let rc_file = out.join("app.rc");
    std::fs::write(&rc_file, rc).expect("write app.rc");

    let msvc = env == "msvc";
    if msvc {
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}", manifest.display());
    }
    // rc.exe (MSVC / Windows SDK) or windres (MinGW). If neither is available the
    // build still succeeds, just without the icon; the app sets DPI awareness at runtime.
    let macros: &[&str] = if msvc { &[] } else { &["EMBED_MANIFEST"] };
    if let Err(e) = embed_resource::compile(&rc_file, macros).manifest_optional() {
        println!("cargo:warning=app.rc not embedded (icon/version info missing): {e}");
    }
}
