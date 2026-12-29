//! Chained prerequisite health check for Costa Rica Firma Digital:
//! 1. Drivers (`idoPKCS.dll`, `asepkcs.dll`, `eTPKCS11.dll`, `gclib.dll`, `opensc-pkcs11.dll`)
//! 2. Lector USB + `(FIRMA)` signing certificates across ALL detected drivers
//! 3. Conexión BCCR (`tsa.sinpe.fi.cr:80`)

use std::collections::HashSet;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Utc};
use der::Decode;
use x509_cert::Certificate;

use crate::card::{discover_pkcs11_paths, extract_cn, list_card_certificates};

/// Summary of a detected PKCS#11 driver library.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DetectedDriver {
    pub name: String,
    pub path: String,
    pub cards_found: usize,
}

/// Summary of an available `(FIRMA)` signer on an inserted smart card.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AvailableSigner {
    pub slot_index: usize,
    pub pkcs11_path: String,
    pub driver_name: String,
    pub token_label: String,
    pub cn: String,
    pub display_name: String,
    pub cedula: Option<String>,
    pub issuer: String,
    pub valid_until: Option<String>,
    pub is_expired: bool,
    pub days_until_expiry: Option<i64>,
}

/// Result of the 3-step chained prerequisite check.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HealthStatus {
    pub drivers_ok: bool,
    pub drivers_path: Option<String>,
    pub detected_drivers: Vec<DetectedDriver>,
    pub reader_ok: bool,
    pub signers: Vec<AvailableSigner>,
    pub bccr_ok: bool,
    pub summary: String,
    pub ready: bool,
}

/// Run the 3-step prerequisite check (Drivers -> Lector USB -> Conexión BCCR),
/// scanning ALL installed PKCS#11 drivers so multi-card & dual-driver PCs work seamlessly.
pub fn check_prerequisites(custom_pkcs11: Option<&str>) -> HealthStatus {
    // 1. Discover ALL installed PKCS#11 drivers (in strict priority order: newest -> legacy -> fallback)
    let pkcs11_paths = discover_pkcs11_paths(custom_pkcs11);

    // 2. Scan EVERY installed driver for (FIRMA) certificates, deduplicating identical cards
    let mut detected_drivers = Vec::new();
    let mut signers = Vec::new();
    let mut seen_cards: HashSet<(String, Option<String>)> = HashSet::new();

    for path in &pkcs11_paths {
        let driver_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("pkcs11.dll")
            .to_string();
        let path_str = path.display().to_string();

        // Isolate broken/32-bit/unresponsive PKCS#11 DLLs silently so a bad leftover driver never breaks discovery
        let probe = std::panic::catch_unwind(|| list_card_certificates(path));
        let Ok(Ok(certs)) = probe else {
            tracing::warn!("Skipping unusable PKCS#11 driver: {path_str}");
            continue;
        };

        let mut cards_found = 0usize;
        for cert in certs.into_iter().filter(|c| c.is_signing_cert) {
            cards_found += 1;
            let cn = extract_cn(&cert.subject).unwrap_or_else(|| cert.subject.clone());
            let cedula = extract_serial_number(&cert.subject);

            // Priority order: newest driver (idoPKCS.dll) always wins if two drivers expose the same card
            let dedup_key = (cn.clone(), cedula.clone());
            if !seen_cards.insert(dedup_key) {
                continue;
            }

            let display_name = cn
                .strip_suffix("(FIRMA)")
                .unwrap_or(&cn)
                .trim()
                .to_string();
            let issuer = extract_cn(&cert.issuer).unwrap_or(cert.issuer);
            let (valid_until, is_expired, days_until_expiry) =
                extract_cert_validity(&cert.cert_der);
            signers.push(AvailableSigner {
                slot_index: cert.slot_index,
                pkcs11_path: path_str.clone(),
                driver_name: driver_name.clone(),
                token_label: cert.token_label,
                cn,
                display_name,
                cedula,
                issuer,
                valid_until,
                is_expired,
                days_until_expiry,
            });
        }

        detected_drivers.push(DetectedDriver {
            name: driver_name,
            path: path_str,
            cards_found,
        });
    }

    let drivers_ok = !detected_drivers.is_empty();
    let drivers_path = detected_drivers.first().map(|d| d.path.clone());
    let reader_ok = !signers.is_empty();

    // 3. Conexión BCCR (fast 2.5s TCP connect check to tsa.sinpe.fi.cr:80)
    let bccr_ok = probe_bccr_tsa();

    let (ready, summary) = if !drivers_ok {
        (false, "Faltan drivers".to_string())
    } else if !reader_ok {
        (false, "Error de lector".to_string())
    } else if !bccr_ok {
        (false, "Sin conexión".to_string())
    } else {
        (true, "Listo".to_string())
    };

    HealthStatus {
        drivers_ok,
        drivers_path,
        detected_drivers,
        reader_ok,
        signers,
        bccr_ok,
        summary,
        ready,
    }
}

fn probe_bccr_tsa() -> bool {
    let Ok(mut addrs) = "tsa.sinpe.fi.cr:80".to_socket_addrs() else {
        return false;
    };
    let Some(addr) = addrs.next() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(2500)).is_ok()
}

fn extract_cert_validity(cert_der: &[u8]) -> (Option<String>, bool, Option<i64>) {
    let Ok(parsed) = Certificate::from_der(cert_der) else {
        return (None, false, None);
    };
    let nb = parsed
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs() as i64;
    let na = parsed
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs() as i64;
    let now = Utc::now().timestamp();
    let is_expired = now > na || now < nb;
    let days_left = (na - now) / 86_400;
    let cr_offset = FixedOffset::west_opt(6 * 3600).unwrap();
    let formatted = DateTime::from_timestamp(na, 0)
        .map(|dt| dt.with_timezone(&cr_offset).format("%d/%m/%Y").to_string());
    (formatted, is_expired, Some(days_left))
}

fn extract_serial_number(dn: &str) -> Option<String> {
    for part in dn.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("SERIALNUMBER=") {
            return Some(val.trim().to_string());
        }
    }
    None
}
