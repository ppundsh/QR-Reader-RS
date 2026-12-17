//! Platform-independent parts: content analysis (homoglyphs, spoofed URLs,
//! invisible characters, command-injection hints) and Punycode decoding.
//! Kept separate from the Win32 UI so it can be unit-tested anywhere.

pub mod i18n;
pub mod analysis;
pub mod b64;
pub mod confusables;
pub mod decode;
pub mod punycode;
pub mod sbom;
pub mod wipe;
