//! One-step PAdES-B-LTA PDF signing and verification pipeline for Costa Rica Firma Digital.

use std::io::Write;
use std::sync::Arc;

use chrono::{FixedOffset, Utc};
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use const_oid::ObjectIdentifier;
use der::asn1::SetOfVec;
use der::{Any, Decode, Encode, Reader};
use lopdf::{Document, Object, ObjectId};
use sha2::{Digest, Sha256};
use underskrift::core::doc_timestamp::{add_document_timestamp, DocTimestampOptions};
use underskrift::core::parser;
use underskrift::crypto::algorithm::DigestAlgorithm;
use underskrift::crypto::traits::CryptoSigner;
use underskrift::ltv::{compute_vri_key, CrlClient, DssBuilder, OcspClient, VriEntry};
use underskrift::tsp::TsaClient;
use underskrift::verify::{SignatureVerifier, VerificationReport};
use underskrift::visual::layout::{SignatureLayout, SignatureRect, VisibleSignatureConfig};
use underskrift::{PadesLevel, PdfSigner, SigningOptions, SubFilter};
use x509_cert::attr::Attribute;
use x509_cert::Certificate;

use crate::bccr::{build_bccr_trust_stores, resolve_issuer_chain, BCCR_TSA_URL};
use crate::error::{FirmaError, Result};
use crate::stamp::{
    sanitize_reason, CostaRicaStampRenderer, DEFAULT_STAMP_HEIGHT,
    DEFAULT_STAMP_HEIGHT_WITH_REASON, DEFAULT_STAMP_WIDTH,
};

/// OID for `id-aa-signatureTimeStampToken` (RFC 3161 / PAdES-B-T).
const OID_SIGNATURE_TIMESTAMP_TOKEN: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");

/// Options for one-step PDF signing.
#[derive(Debug, Clone)]
pub struct SignPdfRequest {
    /// 1-based page number for the visible signature (ignored if `rect` is `None`).
    pub page: u32,
    /// Visible signature rectangle `[llx, lly, urx, ury]` in PDF points. `None` = invisible signature.
    pub rect: Option<[f32; 4]>,
    /// Signer display name (CN) for visual stamp.
    pub signer_name: String,
    /// Optional reason.
    pub reason: Option<String>,
    /// Optional location (defaults to "Costa Rica").
    pub location: Option<String>,
    /// TSA URL (defaults to BCCR SINPE TSA).
    pub tsa_url: String,
    /// Whether to embed LTV (DSS/CRLs/OCSP) + Document Timestamp (PAdES-B-LTA).
    pub enable_lta: bool,
    /// Local BCCR/MICITT CA certificate pool (used to resolve both signer and TSA chains for DSS).
    pub ca_pool: Vec<(String, Vec<u8>)>,
}

impl Default for SignPdfRequest {
    fn default() -> Self {
        Self {
            page: 1,
            rect: Some([
                50.0,
                50.0,
                50.0 + DEFAULT_STAMP_WIDTH,
                50.0 + DEFAULT_STAMP_HEIGHT,
            ]),
            signer_name: String::new(),
            reason: None,
            location: Some("Costa Rica".to_string()),
            tsa_url: BCCR_TSA_URL.to_string(),
            enable_lta: true,
            ca_pool: Vec::new(),
        }
    }
}

/// A single visible stamp placement `(page, x, y)` in 1-based page & PDF points from bottom-left,
/// with optional custom `(width_pt, height_pt)` for smart-fit + user corner resizing.
#[derive(Debug, Clone, Copy)]
pub struct StampPlacement {
    pub page: u32,
    pub x: f32,
    pub y: f32,
    pub width_pt: Option<f32>,
    pub height_pt: Option<f32>,
}

/// Build a stamp rectangle `[llx, lly, urx, ury]` from a 1-click `(x, y)` origin.
pub fn stamp_rect_at(x: f32, y: f32, has_reason: bool) -> [f32; 4] {
    let h = if has_reason {
        DEFAULT_STAMP_HEIGHT_WITH_REASON
    } else {
        DEFAULT_STAMP_HEIGHT
    };
    [x, y, x + DEFAULT_STAMP_WIDTH, y + h]
}

/// Apply one or more visible stamps (or a single invisible signature if `placements` is empty)
/// in a single smart-card PIN session, producing full PAdES-B-LTA for each signature.
pub async fn sign_pdf_multi_stamp(
    pdf_bytes: &[u8],
    signer: &dyn CryptoSigner,
    base_req: &SignPdfRequest,
    placements: &[StampPlacement],
) -> Result<Vec<u8>> {
    if placements.is_empty() {
        return sign_pdf_one_step(pdf_bytes, signer, base_req).await;
    }

    let (default_w, default_h) =
        crate::stamp::smart_stamp_size(&base_req.signer_name, base_req.reason.as_deref());

    let mut current = pdf_bytes.to_vec();
    for p in placements {
        let mut step_req = base_req.clone();
        step_req.page = p.page;
        let w = p.width_pt.unwrap_or(default_w).clamp(76.0, 520.0);
        let h = p.height_pt.unwrap_or(default_h).clamp(16.0, 140.0);
        step_req.rect = Some([p.x, p.y, p.x + w, p.y + h]);
        current = sign_pdf_one_step(&current, signer, &step_req).await?;
    }
    Ok(current)
}

/// Sign a PDF in ONE step:
/// 1. Create PAdES (`ETSI.CAdES.detached`) signature with optional clean 2-column visual stamp.
/// 2. If `enable_lta`: fetch BCCR CRLs/OCSP and embed `/DSS` (PAdES-B-LT).
/// 3. If `enable_lta`: append `/Type /DocTimeStamp` from `http://tsa.sinpe.fi.cr/tsahttp/` (PAdES-B-LTA).
pub async fn sign_pdf_one_step(
    pdf_bytes: &[u8],
    signer: &dyn CryptoSigner,
    req: &SignPdfRequest,
) -> Result<Vec<u8>> {
    // Costa Rica is UTC-6 year-round (no DST)
    let cr_offset = FixedOffset::west_opt(6 * 3600).unwrap();
    let now_cr = Utc::now().with_timezone(&cr_offset);
    let date_str = now_cr.format("%Y-%m-%d %H:%M -06:00").to_string();

    let page_zero_indexed = req.page.saturating_sub(1);

    let clean_reason = req.reason.as_deref().and_then(sanitize_reason);

    let visible_signature = req.rect.map(|[llx, lly, urx, ury]| VisibleSignatureConfig {
        page: page_zero_indexed,
        rect: SignatureRect::Absolute { llx, lly, urx, ury },
        layout: SignatureLayout::Custom(Arc::new(CostaRicaStampRenderer {
            signer_name: req.signer_name.clone(),
            date_str: date_str.clone(),
            reason: clean_reason.clone(),
        })),
        background_color: None,
        border: None,
    });

    let options = SigningOptions {
        sub_filter: SubFilter::Pades,
        pades_level: if req.enable_lta {
            PadesLevel::BLTA
        } else {
            PadesLevel::BB
        },
        digest_algorithm: DigestAlgorithm::Sha256,
        field_name: next_signature_field_name(pdf_bytes),
        page: page_zero_indexed,
        reason: clean_reason,
        location: req.location.clone(),
        content_size: 24576, // Room for full BCCR chain + inner CMS signature timestamp
        tsa_url: Some(req.tsa_url.clone()),
        visible_signature,
        ..Default::default()
    };

    // Step 1: Sign PDF with smart card (PAdES-B-B incremental update)
    let mut output = PdfSigner::new().options(options).sign(pdf_bytes, signer).await?;

    if !req.enable_lta {
        return Ok(output);
    }

    let tsa = TsaClient::new(&req.tsa_url);

    // Step 2: Embed RFC 3161 Signature Timestamp inside CMS unsignedAttrs (upgrades B-B -> PAdES-B-T)
    let (updated_cms_der, tst_der) = embed_cms_signature_timestamp(&mut output, &tsa).await?;

    // Step 3: Collect certificates + CRLs/OCSP for BOTH the signer chain AND the TSA chain,
    // then embed /DSS + /VRI (upgrades B-T -> PAdES-B-LT, required by GAUDI for full LTV!)
    let signer_chain_certs: Vec<Certificate> = signer
        .certificate_chain_der()
        .into_iter()
        .filter_map(|der| Certificate::from_der(der).ok())
        .collect();

    let tsa_chain_certs = extract_tsa_chain_certs(&tst_der, &req.ca_pool);

    let mut dss_builder = DssBuilder::new();
    let ocsp_client = OcspClient::new();
    let crl_client = CrlClient::new();

    if !signer_chain_certs.is_empty() {
        if let Err(e) = dss_builder
            .collect_validation_data(&signer_chain_certs, &ocsp_client, &crl_client)
            .await
        {
            tracing::warn!("Partial signer LTV/DSS collection warning: {e}");
        }
    }

    if !tsa_chain_certs.is_empty() {
        if let Err(e) = dss_builder
            .collect_validation_data(&tsa_chain_certs, &ocsp_client, &crl_client)
            .await
        {
            tracing::warn!("Partial TSA LTV/DSS collection warning: {e}");
        }
    }

    if !dss_builder.is_empty() {
        let vri_key = compute_vri_key(&updated_cms_der);
        dss_builder.add_vri_entry(
            vri_key,
            VriEntry {
                certs: dss_builder.certificates.clone(),
                ocsps: dss_builder.ocsp_responses.clone(),
                crls: dss_builder.crls.clone(),
            },
        );
        output = append_dss_incremental(&output, &dss_builder)?;
    }

    // Step 4: Append RFC 3161 Document Timestamp from BCCR SINPE TSA (upgrades B-LT -> PAdES-B-LTA)
    let ts_opts = DocTimestampOptions {
        content_size: 16384,
        field_name: format!("DocTimeStamp_{}", now_cr.timestamp_millis()),
        page: page_zero_indexed,
    };
    output = add_document_timestamp(&output, &tsa, &ts_opts).await?;

    Ok(output)
}

/// Extract the TSA signing certificate(s) from an RFC 3161 TimeStampToken DER and resolve their
/// full issuer chain (`TSA SINPE v4` -> `CA POLITICA SELLADO DE TIEMPO` -> `CA RAIZ NACIONAL`).
pub(crate) fn extract_tsa_chain_certs(tst_der: &[u8], ca_pool: &[(String, Vec<u8>)]) -> Vec<Certificate> {
    let Ok(ci) = ContentInfo::from_der(tst_der) else {
        return Vec::new();
    };
    let Ok(sd_der) = ci.content.to_der() else {
        return Vec::new();
    };
    let Ok(sd) = SignedData::from_der(&sd_der) else {
        return Vec::new();
    };

    let mut embedded_certs: Vec<Certificate> = Vec::new();
    if let Some(cert_set) = sd.certificates {
        for choice in cert_set.0.iter() {
            if let cms::cert::CertificateChoices::Certificate(cert) = choice {
                embedded_certs.push(cert.clone());
            }
        }
    }

    if embedded_certs.is_empty() {
        return Vec::new();
    }

    // Start from the leaf TSA cert (non-CA or first cert) and resolve full chain up to root
    let leaf = embedded_certs
        .iter()
        .find(|c| {
            let subj = c.tbs_certificate.subject.to_string().to_uppercase();
            subj.contains("TSA") || !subj.contains("CA ")
        })
        .unwrap_or(&embedded_certs[0]);

    let Ok(leaf_der) = leaf.to_der() else {
        return embedded_certs;
    };

    // Combine embedded certs + local CA pool so chain resolution finds every intermediate & root
    let mut combined_pool = ca_pool.to_vec();
    for c in &embedded_certs {
        if let Ok(d) = c.to_der() {
            combined_pool.push((c.tbs_certificate.subject.to_string(), d));
        }
    }

    let mut full_chain = vec![leaf.clone()];
    for issuer_der in resolve_issuer_chain(&leaf_der, &combined_pool) {
        if let Ok(issuer_cert) = Certificate::from_der(&issuer_der) {
            full_chain.push(issuer_cert);
        }
    }
    full_chain
}

/// Inject an RFC 3161 `id-aa-signatureTimeStampToken` unsigned attribute into the most recently
/// added PDF signature's `/Contents` hex placeholder in-place (preserving `/ByteRange`).
/// Returns `(updated_cms_der, raw_tst_der)`.
async fn embed_cms_signature_timestamp(
    pdf_bytes: &mut [u8],
    tsa: &TsaClient,
) -> Result<(Vec<u8>, Vec<u8>)> {
    // Locate the last `/Contents <...>` hex placeholder (from the signature we just wrote)
    let marker = b"/Contents <";
    let start_pos = pdf_bytes
        .windows(marker.len())
        .rposition(|w| w == marker)
        .ok_or_else(|| FirmaError::Tsa("Could not locate /Contents hex placeholder".into()))?
        + marker.len();
    let rel_end = pdf_bytes[start_pos..]
        .iter()
        .position(|&b| b == b'>')
        .ok_or_else(|| FirmaError::Tsa("Unterminated /Contents hex string".into()))?;
    let hex_slot_len = rel_end;
    let hex_slice = &pdf_bytes[start_pos..start_pos + hex_slot_len];

    // Decode hex and strip trailing zero padding using DER length
    let padded_bytes = hex::decode(hex_slice)
        .map_err(|e| FirmaError::Tsa(format!("Failed to decode /Contents hex: {e}")))?;

    let mut ci = ContentInfo::from_der(trim_der(&padded_bytes)?)
        .map_err(|e| FirmaError::Tsa(format!("Failed to parse CMS ContentInfo: {e}")))?;
    let ci_content_der = ci
        .content
        .to_der()
        .map_err(|e| FirmaError::Tsa(format!("Failed to encode CMS content: {e}")))?;
    let mut sd = SignedData::from_der(&ci_content_der)
        .map_err(|e| FirmaError::Tsa(format!("Failed to parse CMS SignedData: {e}")))?;

    let mut signer_infos_vec = sd.signer_infos.0.into_vec();
    let signer_info = signer_infos_vec
        .get_mut(0)
        .ok_or_else(|| FirmaError::Tsa("CMS SignedData has no SignerInfo".into()))?;

    // RFC 3161 / ETSI EN 319 142-1: timestamp the SHA-256 hash of SignerInfo.signature
    let sig_hash = Sha256::digest(signer_info.signature.as_bytes());
    let tst_der = tsa
        .timestamp(&sig_hash)
        .await
        .map_err(|e| FirmaError::Tsa(format!("BCCR TSA request failed: {e}")))?;

    let tst_any = Any::from_der(&tst_der)
        .map_err(|e| FirmaError::Tsa(format!("Invalid TSA token DER: {e}")))?;
    let mut values = SetOfVec::new();
    values
        .insert(tst_any)
        .map_err(|e| FirmaError::Tsa(format!("Failed to build timestamp attr set: {e}")))?;
    let ts_attr = Attribute {
        oid: OID_SIGNATURE_TIMESTAMP_TOKEN,
        values,
    };

    let mut unsigned = signer_info.unsigned_attrs.take().unwrap_or_default();
    unsigned
        .insert(ts_attr)
        .map_err(|e| FirmaError::Tsa(format!("Failed to insert unsigned attr: {e}")))?;
    signer_info.unsigned_attrs = Some(unsigned);

    sd.signer_infos.0 = SetOfVec::try_from(signer_infos_vec)
        .map_err(|e| FirmaError::Tsa(format!("Failed to rebuild SignerInfos set: {e}")))?;

    // Re-encode SignedData -> ContentInfo -> DER
    let new_sd_der = sd
        .to_der()
        .map_err(|e| FirmaError::Tsa(format!("Failed to re-encode SignedData: {e}")))?;
    ci.content = Any::from_der(&new_sd_der)
        .map_err(|e| FirmaError::Tsa(format!("Failed to wrap SignedData Any: {e}")))?;
    let new_cms_der = ci
        .to_der()
        .map_err(|e| FirmaError::Tsa(format!("Failed to re-encode ContentInfo: {e}")))?;

    let new_hex = hex::encode_upper(&new_cms_der);
    if new_hex.len() > hex_slot_len {
        return Err(FirmaError::Tsa(format!(
            "Timestamped CMS ({} bytes) exceeds reserved /Contents ({} bytes)",
            new_cms_der.len(),
            hex_slot_len / 2
        )));
    }

    // Overwrite hex slot in-place and zero-pad remainder
    pdf_bytes[start_pos..start_pos + new_hex.len()].copy_from_slice(new_hex.as_bytes());
    for b in &mut pdf_bytes[start_pos + new_hex.len()..start_pos + hex_slot_len] {
        *b = b'0';
    }

    Ok((new_cms_der, tst_der))
}

/// Trim trailing zero-padding from a DER SEQUENCE buffer using its outer TLV length.
fn trim_der(buf: &[u8]) -> Result<&[u8]> {
    let mut reader = der::SliceReader::new(buf)
        .map_err(|e| FirmaError::Tsa(format!("Invalid DER header: {e}")))?;
    let header = der::Header::decode(&mut reader)
        .map_err(|e| FirmaError::Tsa(format!("Failed to decode DER header: {e}")))?;
    let header_len = usize::try_from(reader.position())
        .map_err(|_| FirmaError::Tsa("DER header length overflow".into()))?;
    let body_len = usize::try_from(header.length)
        .map_err(|_| FirmaError::Tsa("DER body length overflow".into()))?;
    let total = header_len + body_len;
    if total > buf.len() {
        return Err(FirmaError::Tsa("Truncated DER CMS payload".into()));
    }
    Ok(&buf[..total])
}

/// Append a `/DSS` dictionary to a signed PDF as a plain incremental update (preserves all prior signatures).
fn append_dss_incremental(pdf_bytes: &[u8], dss: &DssBuilder) -> Result<Vec<u8>> {
    let mut doc = Document::load_mem(pdf_bytes)
        .map_err(|e| underskrift::PdfSignError::Core(underskrift::error::CoreError::Lopdf(e)))?;
    let meta = parser::extract_metadata(&doc)?;
    let max_before = doc.max_id;

    let dss_obj = dss
        .build_dss_dict(&mut doc)
        .map_err(underskrift::PdfSignError::Ltv)?;
    let dss_id = doc.add_object(dss_obj);

    // Attach /DSS to Catalog
    let catalog_id = meta.root_id;
    if let Ok(Object::Dictionary(cat)) = doc.get_object_mut(catalog_id) {
        cat.set("DSS", Object::Reference(dss_id));
    }

    let mut objects: Vec<(ObjectId, Object)> = Vec::new();
    if let Ok(cat) = doc.get_object(catalog_id) {
        objects.push((catalog_id, cat.clone()));
    }
    for obj_num in (max_before + 1)..=doc.max_id {
        let oid = (obj_num, 0);
        if let Ok(obj) = doc.get_object(oid) {
            objects.push((oid, obj.clone()));
        }
    }

    let mut buf = pdf_bytes.to_vec();
    if buf.last() != Some(&b'\n') {
        buf.push(b'\n');
    }

    let mut xref_entries: Vec<(ObjectId, usize)> = Vec::with_capacity(objects.len());
    for (oid, obj) in &objects {
        let offset = buf.len();
        xref_entries.push((*oid, offset));
        writeln!(buf, "{} {} obj", oid.0, oid.1)?;
        write_pdf_object(&mut buf, obj)?;
        buf.extend_from_slice(b"\nendobj\n");
    }

    // Write standard PDF xref subsections
    let xref_offset = buf.len();
    buf.extend_from_slice(b"xref\n");
    for (oid, offset) in &xref_entries {
        writeln!(buf, "{} 1", oid.0)?;
        write!(buf, "{:010} {:05} n \n", offset, oid.1)?;
    }

    let new_size = meta.trailer_size.max(doc.max_id + 1);
    writeln!(
        buf,
        "trailer\n<< /Size {} /Root {} {} R /Prev {} >>\nstartxref\n{}\n%%EOF",
        new_size, meta.root_id.0, meta.root_id.1, meta.xref_offset, xref_offset
    )?;

    Ok(buf)
}

/// Minimal PDF object serializer for incremental `/DSS` updates (dicts, arrays, streams, refs, primitives).
fn write_pdf_object(buf: &mut Vec<u8>, obj: &Object) -> std::io::Result<()> {
    match obj {
        Object::Null => buf.extend_from_slice(b"null"),
        Object::Boolean(b) => buf.extend_from_slice(if *b { b"true" } else { b"false" }),
        Object::Integer(i) => write!(buf, "{i}")?,
        Object::Real(r) => write!(buf, "{r}")?,
        Object::Name(n) => {
            buf.push(b'/');
            for &b in n {
                if b <= 0x20 || b >= 0x7f || matches!(b, b'#' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%') {
                    write!(buf, "#{:02X}", b)?;
                } else {
                    buf.push(b);
                }
            }
        }
        Object::String(bytes, lopdf::StringFormat::Hexadecimal) => {
            buf.push(b'<');
            buf.extend_from_slice(hex::encode_upper(bytes).as_bytes());
            buf.push(b'>');
        }
        Object::String(bytes, lopdf::StringFormat::Literal) => {
            buf.push(b'(');
            for &b in bytes {
                match b {
                    b'\\' => buf.extend_from_slice(b"\\\\"),
                    b'(' => buf.extend_from_slice(b"\\("),
                    b')' => buf.extend_from_slice(b"\\)"),
                    b'\r' => buf.extend_from_slice(b"\\r"),
                    b'\n' => buf.extend_from_slice(b"\\n"),
                    _ => buf.push(b),
                }
            }
            buf.push(b')');
        }
        Object::Array(arr) => {
            buf.push(b'[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    buf.push(b' ');
                }
                write_pdf_object(buf, item)?;
            }
            buf.push(b']');
        }
        Object::Dictionary(dict) => {
            buf.extend_from_slice(b"<< ");
            for (k, v) in dict.iter() {
                write_pdf_object(buf, &Object::Name(k.clone()))?;
                buf.push(b' ');
                write_pdf_object(buf, v)?;
                buf.push(b' ');
            }
            buf.extend_from_slice(b">>");
        }
        Object::Stream(stream) => {
            let mut dict = stream.dict.clone();
            dict.set("Length", Object::Integer(stream.content.len() as i64));
            write_pdf_object(buf, &Object::Dictionary(dict))?;
            buf.extend_from_slice(b"\nstream\n");
            buf.extend_from_slice(&stream.content);
            buf.extend_from_slice(b"\nendstream");
        }
        Object::Reference(id) => write!(buf, "{} {} R", id.0, id.1)?,
    }
    Ok(())
}

/// Choose a unique signature field name so multi-signature PDFs never collide.
fn next_signature_field_name(pdf_bytes: &[u8]) -> String {
    let existing = underskrift::inspect_signatures(pdf_bytes)
        .map(|s| s.signatures.len())
        .unwrap_or(0);
    format!("FirmaCR_{}", existing + 1)
}

/// Verify all signatures in a PDF against the local BCCR trust store.
pub fn verify_pdf(
    pdf_bytes: &[u8],
    ca_pool: &[(String, Vec<u8>)],
) -> Result<VerificationReport> {
    let trust_set = build_bccr_trust_stores(ca_pool);
    let verifier = SignatureVerifier::new(&trust_set);
    Ok(verifier.verify_pdf(pdf_bytes)?)
}
