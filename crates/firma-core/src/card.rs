//! PKCS#11 smart card discovery, `(FIRMA)` certificate selection, and `CryptoSigner` implementation.
//!
//! Designed for Costa Rica BCCR / SINPE JCOP4 (Idopte `idoPKCS.dll`) and legacy Athena (`asepkcs.dll`) cards.
//! Never auto-retries failed PINs to protect against the 3-strike smart card lockout.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, CertificateType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use der::Decode;
use underskrift::crypto::algorithm::{DigestAlgorithm, SignatureAlgorithm};
use underskrift::crypto::traits::CryptoSigner;
use underskrift::error::CryptoError;
use x509_cert::Certificate;
use zeroize::Zeroizing;

use crate::error::{FirmaError, Result};
use crate::DEFAULT_PKCS11_PATHS;

/// Metadata about a certificate discovered on a smart card.
#[derive(Debug, Clone)]
pub struct CardCertInfo {
    pub slot_index: usize,
    pub token_label: String,
    pub label: String,
    pub subject: String,
    pub issuer: String,
    pub is_signing_cert: bool,
    pub cert_id: Vec<u8>,
    pub cert_der: Vec<u8>,
}

/// Resolve the PKCS#11 library path (explicit override or default BCCR/Idopte paths).
pub fn resolve_pkcs11_path(custom: Option<&str>) -> Result<PathBuf> {
    if let Some(p) = custom {
        let path = PathBuf::from(p);
        if path.exists() {
            return Ok(path);
        }
        return Err(FirmaError::MiddlewareNotFound(p.to_string()));
    }

    for candidate in DEFAULT_PKCS11_PATHS {
        let path = Path::new(candidate);
        if path.exists() {
            return Ok(path.to_path_buf());
        }
    }

    Err(FirmaError::MiddlewareNotFound(
        DEFAULT_PKCS11_PATHS.join(", "),
    ))
}

/// Discover ALL installed PKCS#11 middleware libraries on this system (in priority order).
pub fn discover_pkcs11_paths(custom: Option<&str>) -> Vec<PathBuf> {
    if let Some(p) = custom {
        let path = PathBuf::from(p);
        return if path.exists() { vec![path] } else { Vec::new() };
    }
    DEFAULT_PKCS11_PATHS
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect()
}

/// Process-wide singleton PKCS#11 context cache (keyed by DLL path).
/// Calling C_Initialize / C_Finalize repeatedly in the same process corrupts internal PC/SC state
/// in Athena (`asepkcs.dll`) and older BCCR middleware builds, causing `C_SignInit` -> `CKR_GENERAL_ERROR`.
static PKCS11_CACHE: OnceLock<Mutex<HashMap<PathBuf, Pkcs11>>> = OnceLock::new();

fn get_pkcs11_context(pkcs11_path: &Path) -> Result<Pkcs11> {
    let mutex = PKCS11_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = mutex
        .lock()
        .map_err(|_| FirmaError::Pkcs11("PKCS#11 context lock poisoned".into()))?;

    if let Some(ctx) = guard.get(pkcs11_path) {
        return Ok(ctx.clone());
    }

    let pkcs11 = Pkcs11::new(pkcs11_path).map_err(|e| FirmaError::Pkcs11(e.to_string()))?;
    pkcs11
        .initialize(CInitializeArgs::OsThreads)
        .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;
    guard.insert(pkcs11_path.to_path_buf(), pkcs11.clone());
    Ok(pkcs11)
}

/// Inspect all connected smart card slots and list X.509 certificates without requiring a PIN.
pub fn list_card_certificates(pkcs11_path: &Path) -> Result<Vec<CardCertInfo>> {
    let pkcs11 = get_pkcs11_context(pkcs11_path)?;

    let slots = pkcs11
        .get_slots_with_token()
        .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;

    let mut certs = Vec::new();
    for (slot_index, slot) in slots.into_iter().enumerate() {
        let token_info = pkcs11
            .get_token_info(slot)
            .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;
        let token_label = token_info.label().trim().to_string();

        let session = pkcs11
            .open_ro_session(slot)
            .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;

        let template = vec![
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
        ];
        let handles = session
            .find_objects(&template)
            .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;

        for handle in handles {
            let attrs = session
                .get_attributes(
                    handle,
                    &[
                        AttributeType::Label,
                        AttributeType::Id,
                        AttributeType::Value,
                    ],
                )
                .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;

            let mut label = String::new();
            let mut cert_id = Vec::new();
            let mut cert_der = Vec::new();

            for attr in attrs {
                match attr {
                    Attribute::Label(v) => label = String::from_utf8_lossy(&v).trim().to_string(),
                    Attribute::Id(v) => cert_id = v,
                    Attribute::Value(v) => cert_der = v,
                    _ => {}
                }
            }

            if cert_der.is_empty() {
                continue;
            }

            let parsed = Certificate::from_der(&cert_der)
                .map_err(|e| FirmaError::Certificate(e.to_string()))?;
            let subject = parsed.tbs_certificate.subject.to_string();
            let issuer = parsed.tbs_certificate.issuer.to_string();
            let is_signing_cert = is_costa_rica_signing_cert(&parsed, &subject);

            certs.push(CardCertInfo {
                slot_index,
                token_label: token_label.clone(),
                label,
                subject,
                issuer,
                is_signing_cert,
                cert_id,
                cert_der,
            });
        }
    }

    Ok(certs)
}

/// Determine whether an X.509 certificate is the Costa Rica `(FIRMA)` signing certificate
/// rather than the `(AUTENTICACION)` certificate.
fn is_costa_rica_signing_cert(cert: &Certificate, subject: &str) -> bool {
    // Check KeyUsage extension (OID 2.5.29.15) for nonRepudiation / contentCommitment (bit 1)
    let key_usage_oid = const_oid::ObjectIdentifier::new_unwrap("2.5.29.15");
    if let Some(exts) = &cert.tbs_certificate.extensions {
        for ext in exts.iter() {
            if ext.extn_id == key_usage_oid {
                if let Ok(bits) = der::asn1::BitStringRef::from_der(ext.extn_value.as_bytes()) {
                    if let Some(&first_byte) = bits.raw_bytes().first() {
                        // Bit 0 = digitalSignature (0x80), Bit 1 = nonRepudiation (0x40)
                        if (first_byte & 0x40) != 0 {
                            return true;
                        }
                    }
                }
            }
        }
    }
    subject.to_uppercase().contains("(FIRMA)")
}

struct ActivePkcs11Session {
    _pkcs11: Pkcs11,
    pkcs11_path: PathBuf,
    session: Session,
    private_key: ObjectHandle,
}

/// Hardware PKCS#11 signer implementing `underskrift::CryptoSigner`.
/// Automatically fails over to a secondary installed PKCS#11 driver (e.g. `asepkcs.dll`)
/// if the primary driver (e.g. unlicensed `idoPKCS.dll` on a JCOP3 card) succeeds at PIN login
/// but rejects `C_SignInit` / `C_Sign` with a driver error. Never retries on wrong/locked PIN.
pub struct Pkcs11CardSigner {
    active: Mutex<Option<ActivePkcs11Session>>,
    pin: Zeroizing<String>,
    cert_der: Vec<u8>,
    chain_der: Vec<Vec<u8>>,
    signer_cn: String,
    digest_algorithm: DigestAlgorithm,
}

impl Pkcs11CardSigner {
    /// Open a PKCS#11 session, authenticate with the user's PIN (single attempt — never retried),
    /// and locate the matching `(FIRMA)` private key + certificate.
    pub fn open(
        pkcs11_path: &Path,
        pin: Zeroizing<String>,
        slot_index: Option<usize>,
        extra_chain_der: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let pkcs11 = get_pkcs11_context(pkcs11_path)?;

        let slots = pkcs11
            .get_slots_with_token()
            .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;
        if slots.is_empty() {
            return Err(FirmaError::NoCardFound);
        }

        let chosen_slot: Slot = match slot_index {
            Some(idx) => *slots.get(idx).ok_or(FirmaError::NoCardFound)?,
            None => slots[0],
        };

        let session = pkcs11
            .open_ro_session(chosen_slot)
            .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;

        // Authenticate ONCE. Map PIN errors explicitly so callers never retry in a loop.
        let auth_pin = AuthPin::new(pin.as_str().to_string());
        if let Err(err) = session.login(UserType::User, Some(&auth_pin)) {
            let msg = err.to_string();
            if msg.contains("PIN_INCORRECT") || msg.contains("PinIncorrect") {
                return Err(FirmaError::IncorrectPin);
            }
            if msg.contains("PIN_LOCKED") || msg.contains("PinLocked") {
                return Err(FirmaError::PinLocked);
            }
            if !msg.contains("USER_ALREADY_LOGGED_IN") && !msg.contains("UserAlreadyLoggedIn") {
                return Err(FirmaError::Pkcs11(msg));
            }
        }

        // Find the (FIRMA) certificate on the token
        let cert_handles = session
            .find_objects(&[
                Attribute::Class(ObjectClass::CERTIFICATE),
                Attribute::CertificateType(CertificateType::X_509),
            ])
            .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;

        let mut selected: Option<(Vec<u8>, Vec<u8>, String)> = None;
        for handle in cert_handles {
            let attrs = session
                .get_attributes(handle, &[AttributeType::Id, AttributeType::Value])
                .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;
            let mut id = Vec::new();
            let mut der_bytes = Vec::new();
            for attr in attrs {
                match attr {
                    Attribute::Id(v) => id = v,
                    Attribute::Value(v) => der_bytes = v,
                    _ => {}
                }
            }
            if der_bytes.is_empty() {
                continue;
            }
            let parsed = Certificate::from_der(&der_bytes)
                .map_err(|e| FirmaError::Certificate(e.to_string()))?;
            let subject = parsed.tbs_certificate.subject.to_string();
            if is_costa_rica_signing_cert(&parsed, &subject) {
                let cn = extract_cn(&subject).unwrap_or(subject);
                selected = Some((id, der_bytes, cn));
                break;
            }
        }

        let (cert_id, cert_der, signer_cn) = selected.ok_or(FirmaError::NoSigningCertificate)?;

        // Locate the matching private key by CKA_ID
        let key_handles = session
            .find_objects(&[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::Id(cert_id),
            ])
            .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;

        let private_key = *key_handles
            .first()
            .ok_or_else(|| FirmaError::Pkcs11("Matching private key not found on card".into()))?;

        let mut chain_der = Vec::with_capacity(1 + extra_chain_der.len());
        chain_der.push(cert_der.clone());
        chain_der.extend(extra_chain_der);

        Ok(Self {
            active: Mutex::new(Some(ActivePkcs11Session {
                _pkcs11: pkcs11,
                pkcs11_path: pkcs11_path.to_path_buf(),
                session,
                private_key,
            })),
            pin,
            cert_der,
            chain_der,
            signer_cn,
            digest_algorithm: DigestAlgorithm::Sha256,
        })
    }

    pub fn signer_cn(&self) -> &str {
        &self.signer_cn
    }
}

impl Drop for Pkcs11CardSigner {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.lock() {
            if let Some(active) = guard.take() {
                let _ = active.session.logout();
            }
        }
    }
}

/// Try opening an alternate installed PKCS#11 DLL that exposes the exact same certificate DER,
/// authenticate with the already-verified PIN, and return a ready signing session.
fn open_fallback_session(
    fallback_path: &Path,
    pin: &Zeroizing<String>,
    target_cert_der: &[u8],
) -> Result<ActivePkcs11Session> {
    let pkcs11 = get_pkcs11_context(fallback_path)?;
    let slots = pkcs11
        .get_slots_with_token()
        .map_err(|e| FirmaError::Pkcs11(e.to_string()))?;

    for slot in slots {
        let Ok(session) = pkcs11.open_ro_session(slot) else {
            continue;
        };

        // Check if this slot exposes the exact same signing certificate before logging in
        let Ok(cert_handles) = session.find_objects(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
        ]) else {
            continue;
        };

        let mut matched_id: Option<Vec<u8>> = None;
        for handle in cert_handles {
            let Ok(attrs) =
                session.get_attributes(handle, &[AttributeType::Id, AttributeType::Value])
            else {
                continue;
            };
            let mut id = Vec::new();
            let mut der_bytes = Vec::new();
            for attr in attrs {
                match attr {
                    Attribute::Id(v) => id = v,
                    Attribute::Value(v) => der_bytes = v,
                    _ => {}
                }
            }
            if der_bytes == target_cert_der {
                matched_id = Some(id);
                break;
            }
        }

        let Some(cert_id) = matched_id else {
            continue;
        };

        let auth_pin = AuthPin::new(pin.as_str().to_string());
        if let Err(err) = session.login(UserType::User, Some(&auth_pin)) {
            let msg = err.to_string();
            if msg.contains("PIN_INCORRECT") || msg.contains("PinIncorrect") {
                return Err(FirmaError::IncorrectPin);
            }
            if msg.contains("PIN_LOCKED") || msg.contains("PinLocked") {
                return Err(FirmaError::PinLocked);
            }
            if !msg.contains("USER_ALREADY_LOGGED_IN") && !msg.contains("UserAlreadyLoggedIn") {
                continue;
            }
        }

        let Ok(key_handles) = session.find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(cert_id),
        ]) else {
            let _ = session.logout();
            continue;
        };

        if let Some(&private_key) = key_handles.first() {
            return Ok(ActivePkcs11Session {
                _pkcs11: pkcs11,
                pkcs11_path: fallback_path.to_path_buf(),
                session,
                private_key,
            });
        }
        let _ = session.logout();
    }

    Err(FirmaError::Pkcs11(
        "No matching fallback PKCS#11 session found".into(),
    ))
}

/// Extract the Common Name (CN=...) from an RFC 4514 Distinguished Name string.
pub fn extract_cn(dn: &str) -> Option<String> {
    for part in dn.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("CN=") {
            return Some(val.trim().to_string());
        }
    }
    None
}

impl CryptoSigner for Pkcs11CardSigner {
    fn sign_hash(&self, hash: &[u8]) -> std::result::Result<Vec<u8>, CryptoError> {
        // Wrap raw digest in DigestInfo ASN.1 DER structure for CKM_RSA_PKCS (PKCS#1 v1.5)
        let digest_info = build_rsa_digest_info(self.digest_algorithm, hash);
        let mut guard = self
            .active
            .lock()
            .map_err(|_| CryptoError::SigningFailed("PKCS#11 session lock poisoned".into()))?;

        let primary_err = if let Some(ref active) = *guard {
            match active
                .session
                .sign(&Mechanism::RsaPkcs, active.private_key, &digest_info)
            {
                Ok(sig) => return Ok(sig),
                Err(e) => e.to_string(),
            }
        } else {
            "PKCS#11 session unavailable".to_string()
        };

        // Primary driver failed C_SignInit/C_Sign even though PIN login succeeded (e.g. unlicensed
        // Idopte `idoPKCS.dll` rejecting a Bit4id JCOP3 card). Release the failed session and
        // automatically fail over to any secondary installed PKCS#11 driver (e.g. `asepkcs.dll`).
        let failed_path = guard.take().map(|a| {
            let p = a.pkcs11_path.clone();
            let _ = a.session.logout();
            p
        });

        tracing::warn!(
            "Primary PKCS#11 driver failed C_Sign ({primary_err}); attempting secondary driver failover..."
        );

        for candidate in discover_pkcs11_paths(None) {
            if failed_path.as_deref() == Some(candidate.as_path()) {
                continue;
            }
            let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                open_fallback_session(&candidate, &self.pin, &self.cert_der)
            }));
            match opened {
                Ok(Ok(fallback)) => {
                    match fallback
                        .session
                        .sign(&Mechanism::RsaPkcs, fallback.private_key, &digest_info)
                    {
                        Ok(sig) => {
                            tracing::info!(
                                "PKCS#11 failover succeeded using {}",
                                candidate.display()
                            );
                            *guard = Some(fallback);
                            return Ok(sig);
                        }
                        Err(e) => {
                            tracing::warn!(
                                "Fallback driver {} also failed C_Sign: {e}",
                                candidate.display()
                            );
                            let _ = fallback.session.logout();
                        }
                    }
                }
                Ok(Err(FirmaError::IncorrectPin)) => {
                    return Err(CryptoError::SigningFailed("PIN_INCORRECT".into()));
                }
                Ok(Err(FirmaError::PinLocked)) => {
                    return Err(CryptoError::SigningFailed("PIN_LOCKED".into()));
                }
                _ => {}
            }
        }

        Err(CryptoError::SigningFailed(format!(
            "PKCS#11 C_Sign failed: {primary_err}"
        )))
    }

    fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn certificate_chain_der(&self) -> Vec<&[u8]> {
        self.chain_der.iter().map(|c| c.as_slice()).collect()
    }

    fn digest_algorithm(&self) -> DigestAlgorithm {
        self.digest_algorithm
    }

    fn signature_algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RsaPkcs1v15
    }
}

/// Build the ASN.1 DER `DigestInfo` prefix + hash for RSA PKCS#1 v1.5 (`CKM_RSA_PKCS`).
fn build_rsa_digest_info(alg: DigestAlgorithm, hash: &[u8]) -> Vec<u8> {
    let prefix: &[u8] = match alg {
        DigestAlgorithm::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        DigestAlgorithm::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        DigestAlgorithm::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        _ => &[],
    };
    let mut out = Vec::with_capacity(prefix.len() + hash.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(hash);
    out
}
