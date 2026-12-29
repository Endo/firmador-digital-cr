//! Core library for Costa Rica Firma Digital (BCCR / SINPE) PDF signing.
//!
//! Designed as a shared Rust core for:
//! - `firma-cli` (ad-hoc command-line signing)
//! - Desktop UI (Tauri 2)
//! - Headless Webapp Agent / SDK
//! - Mobile (iOS via UniFFI)

pub mod bccr;
pub mod card;
pub mod container;
pub mod error;
pub mod health;
pub mod pdf;
pub mod stamp;
pub mod xades;

pub use bccr::BCCR_TSA_URL;
pub use error::{FirmaError, Result};

#[cfg(target_os = "windows")]
pub const DEFAULT_PKCS11_PATHS: &[&str] = &[
    r"C:\Program Files\Smart Card Middleware\bin\idoPKCS.dll",
    r"C:\Windows\System32\idoPKCS.dll",
    r"C:\Windows\System32\asepkcs.dll",
    r"C:\Program Files\Athena\IDProtect Client\asepkcs.dll",
    r"C:\Windows\System32\eTPKCS11.dll",
    r"C:\Program Files\Gemalto\Classic Client\BIN\gclib.dll",
    r"C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
];

#[cfg(target_os = "macos")]
pub const DEFAULT_PKCS11_PATHS: &[&str] = &[
    "/Library/Application Support/Idopte/libidop11.dylib",
    "/Library/Application Support/Athena/libASEP11.dylib",
];

#[cfg(target_os = "linux")]
pub const DEFAULT_PKCS11_PATHS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu/libidop11.so",
    "/usr/lib64/libidop11.so",
    "/usr/lib/libASEP11.so",
];
