//! Chained prerequisite health check for Costa Rica Firma Digital:
//! 1. Drivers (`idoPKCS.dll` / `asepkcs.dll`)
//! 2. Lector USB + `(FIRMA)` signing certificates
//! 3. Conexión BCCR (`tsa.sinpe.fi.cr:80`)

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::card::{extract_cn, list_card_certificates, resolve_pkcs11_path};

/// Summary of an available `(FIRMA)` signer on an inserted smart card.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AvailableSigner {
    pub slot_index: usize,
    pub token_label: String,
    pub cn: String,
    pub display_name: String,
    pub cedula: Option<String>,
    pub issuer: String,
}

/// Result of the 3-step chained prerequisite check.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HealthStatus {
    pub drivers_ok: bool,
    pub drivers_path: Option<String>,
    pub reader_ok: bool,
    pub signers: Vec<AvailableSigner>,
    pub bccr_ok: bool,
    pub summary: String,
    pub ready: bool,
}

/// Run the 3-step prerequisite check (Drivers -> Lector USB -> Conexión BCCR).
pub fn check_prerequisites(custom_pkcs11: Option<&str>) -> HealthStatus {
    // 1. Drivers
    let pkcs11_path = resolve_pkcs11_path(custom_pkcs11).ok();
    let drivers_ok = pkcs11_path.is_some();
    let drivers_path = pkcs11_path.as_ref().map(|p| p.display().to_string());

    // 2. Lector USB & (FIRMA) certificates
    let mut signers = Vec::new();
    if let Some(ref path) = pkcs11_path {
        if let Ok(certs) = list_card_certificates(path) {
            for cert in certs.into_iter().filter(|c| c.is_signing_cert) {
                let cn = extract_cn(&cert.subject).unwrap_or_else(|| cert.subject.clone());
                let display_name = cn
                    .strip_suffix("(FIRMA)")
                    .unwrap_or(&cn)
                    .trim()
                    .to_string();
                let cedula = extract_serial_number(&cert.subject);
                let issuer = extract_cn(&cert.issuer).unwrap_or(cert.issuer);
                signers.push(AvailableSigner {
                    slot_index: cert.slot_index,
                    token_label: cert.token_label,
                    cn,
                    display_name,
                    cedula,
                    issuer,
                });
            }
        }
    }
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

fn extract_serial_number(dn: &str) -> Option<String> {
    for part in dn.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("SERIALNUMBER=") {
            return Some(val.trim().to_string());
        }
    }
    None
}
