//! Costa Rica BCCR / MICITT trust store and intermediate CA certificate loader.

use std::path::Path;

use const_oid::ObjectIdentifier;
use der::{Decode, Reader, SliceReader};
use underskrift::trust::{TrustStore, TrustStoreSet};
use x509_cert::Certificate;

/// Official BCCR / SINPE RFC 3161 Time Stamp Authority URL.
pub const BCCR_TSA_URL: &str = "http://tsa.sinpe.fi.cr/tsahttp/";

/// Default directory where `sfd_Windows_rev26_12.exe` stores BCCR/MICITT CA certificates.
#[cfg(target_os = "windows")]
pub const DEFAULT_BCCR_CERTS_DIR: &str = r"C:\Firma Digital\certificados";

const OID_SKI: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const OID_AKI: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");

/// Load all `.crt` / `.cer` certificates from a directory (DER or PEM) as raw DER bytes.
pub fn load_local_ca_certs(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if !matches!(ext.as_deref(), Some("crt" | "cer" | "der" | "pem")) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if let Some(der_bytes) = normalize_cert_to_der(&bytes) {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            out.push((name, der_bytes));
        }
    }
    out
}

/// Build the issuer chain (excluding the leaf cert itself) for a signer certificate
/// from a pool of local CA certificates, matching strictly by `AKI == SKI` first
/// (critical for Costa Rica BCCR CAs where multiple generations share the exact same DN).
pub fn resolve_issuer_chain(leaf_der: &[u8], ca_pool: &[(String, Vec<u8>)]) -> Vec<Vec<u8>> {
    let Ok(mut current) = Certificate::from_der(leaf_der) else {
        return Vec::new();
    };

    let parsed_pool: Vec<(Certificate, Option<Vec<u8>>, Vec<u8>)> = ca_pool
        .iter()
        .filter_map(|(_, der)| {
            Certificate::from_der(der).ok().map(|c| {
                let ski = extract_ski(&c);
                (c, ski, der.clone())
            })
        })
        .collect();

    let mut chain = Vec::new();
    for _ in 0..6 {
        let issuer_dn = current.tbs_certificate.issuer.to_string();
        let subject_dn = current.tbs_certificate.subject.to_string();
        if issuer_dn == subject_dn {
            break; // Reached self-signed root
        }

        let current_aki = extract_aki(&current);

        // 1. Prefer exact AKI == SKI match (handles multiple CA SINPE v2 generations cleanly!)
        let matched = if let Some(ref aki) = current_aki {
            parsed_pool
                .iter()
                .find(|(c, ski, _)| {
                    c.tbs_certificate.subject.to_string() == issuer_dn
                        && ski.as_deref() == Some(aki.as_slice())
                })
        } else {
            None
        };

        // 2. Fallback to Subject DN match (latest notAfter)
        let chosen = matched.or_else(|| {
            let mut candidates: Vec<&(Certificate, Option<Vec<u8>>, Vec<u8>)> = parsed_pool
                .iter()
                .filter(|(c, _, _)| c.tbs_certificate.subject.to_string() == issuer_dn)
                .collect();
            candidates
                .sort_by_key(|(c, _, _)| c.tbs_certificate.validity.not_after.to_unix_duration());
            candidates.last().copied()
        });

        if let Some((issuer_cert, _, issuer_der)) = chosen {
            chain.push(issuer_der.clone());
            current = issuer_cert.clone();
        } else {
            break;
        }
    }

    chain
}

/// Extract SubjectKeyIdentifier (OID 2.5.29.14) raw bytes from a certificate.
fn extract_ski(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    for ext in exts.iter() {
        if ext.extn_id == OID_SKI {
            if let Ok(octets) = der::asn1::OctetStringRef::from_der(ext.extn_value.as_bytes()) {
                return Some(octets.as_bytes().to_vec());
            }
        }
    }
    None
}

/// Extract AuthorityKeyIdentifier.keyIdentifier (`[0] IMPLICIT OCTET STRING`) from OID 2.5.29.35.
fn extract_aki(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    for ext in exts.iter() {
        if ext.extn_id == OID_AKI {
            // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... }
            let raw = ext.extn_value.as_bytes();
            let mut reader = SliceReader::new(raw).ok()?;
            let seq_header = der::Header::decode(&mut reader).ok()?;
            if seq_header.tag != der::Tag::Sequence {
                continue;
            }
            // Look for context-specific primitive tag [0] (0x80)
            let field_header = der::Header::decode(&mut reader).ok()?;
            if field_header.tag
                == (der::Tag::ContextSpecific {
                    constructed: false,
                    number: der::TagNumber::N0,
                })
            {
                let len = usize::try_from(field_header.length).ok()?;
                let mut key_id = vec![0u8; len];
                reader.read_into(&mut key_id).ok()?;
                return Some(key_id);
            }
        }
    }
    None
}

/// Build a `TrustStoreSet` populated with `CA RAIZ NACIONAL - COSTA RICA v2`
/// (and TSA policy CAs so standalone DocTimeStamp verification can resolve the TSA chain).
pub fn build_bccr_trust_stores(ca_pool: &[(String, Vec<u8>)]) -> TrustStoreSet {
    let mut sig_store = TrustStore::new();
    let mut tsa_store = TrustStore::new();
    for (name, der) in ca_pool {
        let upper = name.to_uppercase();
        if upper.contains("CA RAIZ NACIONAL") {
            let _ = sig_store.add_der_certificate(der);
            let _ = tsa_store.add_der_certificate(der);
        } else if upper.contains("SELLADO DE TIEMPO") {
            let _ = tsa_store.add_der_certificate(der);
        }
    }
    TrustStoreSet::new()
        .with_sig_store(sig_store)
        .with_tsa_store(tsa_store)
}

fn normalize_cert_to_der(bytes: &[u8]) -> Option<Vec<u8>> {
    if Certificate::from_der(bytes).is_ok() {
        return Some(bytes.to_vec());
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if let Ok((label, der)) = der::pem::decode_vec(text.as_bytes()) {
            if label == "CERTIFICATE" && Certificate::from_der(&der).is_ok() {
                return Some(der);
            }
        }
    }
    None
}
