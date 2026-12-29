//! Pure-Rust XAdES-B-LTA signing, verification, and Exclusive XML Canonicalization (`Exc-C14N`).
//!
//! Shared cryptographic core for Costa Rica Firma Digital (BCCR / SINPE) across:
//! - Native enveloped XML (`.xml`)
//! - Native OpenDocument Format (`.odt`, `.ods`, `.odp`)
//! - Native Office Open XML (`.docx`, `.xlsx`, `.pptx`)
//! - Official ETSI ASiC-E containers (`.asice`) for `.doc`, images, and arbitrary files.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use chrono::Utc;
use der::{Decode, Encode};
use quick_xml::events::Event;
use quick_xml::Reader;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use underskrift::crypto::traits::CryptoSigner;
use underskrift::ltv::{CrlClient, DssBuilder, OcspClient};
use underskrift::tsp::TsaClient;
use x509_cert::Certificate;

use crate::bccr::{resolve_issuer_chain, BCCR_TSA_URL};
use crate::card::extract_cn;
use crate::error::{FirmaError, Result};
use crate::pdf::extract_tsa_chain_certs;

pub const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const NS_XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
pub const NS_XADES141: &str = "http://uri.etsi.org/01903/v1.4.1#";
pub const ALG_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const ALG_INC_C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
pub const ALG_ENVELOPED_SIG: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
pub const TYPE_SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";

/// Official Costa Rica Ministerio de Hacienda electronic receipt XAdES-EPES policy.
pub const HACIENDA_POLICY_URL: &str = "https://atv.hacienda.go.cr/ATV/ComprobanteElectronico/docs/esquemas/2016/v4.3/Resoluci%C3%B3n_General_sobre_disposiciones_t%C3%A9cnicas_comprobantes_electr%C3%B3nicos_para_efectos_tributarios.pdf";
pub const HACIENDA_POLICY_SHA256_B64: &str = "0h7Q3dFHhu0bHbcZEgVc07cEcDlquUeG08HG6Iototo=";
const HACIENDA_ROOT_TAGS: &[&str] = &[
    "FacturaElectronica",
    "TiqueteElectronico",
    "NotaDebitoElectronica",
    "NotaCreditoElectronica",
    "FacturaElectronicaCompra",
    "FacturaElectronicaExportacion",
    "MensajeReceptor",
];

/// A `<ds:Reference>` entry passed into `build_xades_lta_signature`.
#[derive(Debug, Clone)]
pub struct XadesReference {
    pub id: Option<String>,
    pub uri: String,
    pub ref_type: Option<String>,
    pub transforms: Vec<String>,
    /// Raw SHA-256 digest bytes (32 bytes).
    pub digest_sha256: Vec<u8>,
    /// Optional raw canonicalized bytes of the referenced resource for XAdES-B-LTA ArchiveTimeStamp.
    pub archive_bytes: Option<Vec<u8>>,
}

/// Options for building a XAdES-B-LTA signature.
#[derive(Debug, Clone)]
pub struct XadesSignOptions {
    pub reason: Option<String>,
    pub location: Option<String>,
    pub tsa_url: String,
    pub enable_lta: bool,
    pub ca_pool: Vec<(String, Vec<u8>)>,
    /// Additional `<ds:Object>` XML elements to embed inside `<ds:Signature>` (e.g. OOXML `idPackageObject`, `idOfficeObject`).
    pub extra_objects: Vec<String>,
    /// Optional explicit signature Id (defaults to `id-{uuid}`).
    pub signature_id: Option<String>,
    /// Use Inclusive C14N (`REC-xml-c14n-20010315`) on `<ds:SignedInfo>` (required for strict Microsoft Word OOXML compatibility).
    pub use_inclusive_c14n: bool,
    /// Embed Costa Rica Ministerio de Hacienda XAdES-EPES `<xades:SignaturePolicyIdentifier>`.
    pub hacienda_epes_policy: bool,
}

impl Default for XadesSignOptions {
    fn default() -> Self {
        Self {
            reason: None,
            location: Some("Costa Rica".to_string()),
            tsa_url: BCCR_TSA_URL.to_string(),
            enable_lta: true,
            ca_pool: Vec::new(),
            extra_objects: Vec::new(),
            signature_id: None,
            use_inclusive_c14n: false,
            hacienda_epes_policy: false,
        }
    }
}

/// Verification summary for a single `<ds:Signature>` inside an XML/ODF/OOXML/ASiC-E document.
#[derive(Debug, Clone)]
pub struct XadesSignatureInfo {
    pub signature_id: String,
    pub signer_name: Option<String>,
    pub signer_id: Option<String>,
    pub signing_time: Option<String>,
    pub reason: Option<String>,
    pub level: String,
    pub integrity_ok: bool,
    pub cert_valid: bool,
    pub chain_trusted: bool,
    pub trust_anchor: Option<String>,
    pub is_hacienda_atv: bool,
    pub timestamp_ok: bool,
    pub is_valid_overall: bool,
}

// ============================================================================
// Exclusive XML Canonicalization (Exc-C14N — http://www.w3.org/2001/10/xml-exc-c14n#)
// ============================================================================

/// Canonicalize an XML document using Exclusive XML Canonicalization (Exc-C14N).
/// If `strip_ds_signatures` is true, any `<Signature>` element in the `http://www.w3.org/2000/09/xmldsig#`
/// namespace and its entire subtree are omitted (implementing the `enveloped-signature` transform).
pub fn exc_c14n(xml_bytes: &[u8], strip_ds_signatures: bool) -> Result<Vec<u8>> {
    exc_c14n_with_context(xml_bytes, strip_ds_signatures, &BTreeMap::new())
}

/// Canonicalize an XML fragment with optional inherited namespace bindings from ancestor elements.
pub fn exc_c14n_with_context(
    xml_bytes: &[u8],
    strip_ds_signatures: bool,
    inherited_ns: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    c14n_internal(xml_bytes, strip_ds_signatures, inherited_ns, false)
}

/// Inclusive XML Canonicalization (`http://www.w3.org/TR/2001/REC-xml-c14n-20010315`),
/// used by Microsoft Word / Office and Agente GAUDI OOXML signatures.
pub fn inclusive_c14n_with_context(
    xml_bytes: &[u8],
    strip_ds_signatures: bool,
    inherited_ns: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    c14n_internal(xml_bytes, strip_ds_signatures, inherited_ns, true)
}

fn c14n_internal(
    xml_bytes: &[u8],
    strip_ds_signatures: bool,
    inherited_ns: &BTreeMap<String, String>,
    inclusive: bool,
) -> Result<Vec<u8>> {
    // Normalize CRLF / CR to LF per XML 1.0 §2.11 before parsing
    let normalized = normalize_line_endings(xml_bytes);
    let mut reader = Reader::from_reader(normalized.as_slice());
    reader.config_mut().trim_text(false);
    reader.config_mut().expand_empty_elements = false;

    let mut out = Vec::with_capacity(normalized.len());
    // Stack of in-scope namespace maps (prefix -> uri, "" for default ns)
    let mut ns_stack: Vec<BTreeMap<String, String>> = vec![inherited_ns.clone()];
    // Stack of namespace maps that have ALREADY been rendered on an ancestor in output
    let mut rendered_stack: Vec<BTreeMap<String, String>> = vec![BTreeMap::new()];
    let mut skip_depth: usize = 0;
    let mut elem_depth: usize = 0;
    let mut buf = Vec::new();

    loop {
        buf.clear();
        match reader
            .read_event_into(&mut buf)
            .map_err(|e| FirmaError::Xml(format!("XML parse error during Exc-C14N: {e}")))?
        {
            Event::Eof => break,
            Event::Decl(_) | Event::DocType(_) | Event::Comment(_) | Event::PI(_) => {
                // Exc-C14N (without comments) strips XML declaration, DOCTYPE, comments;
                // PIs outside root are omitted in our canonicalized signing fragments.
            }
            Event::Start(e) => {
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let (prefix, local) = split_qname(&qname);

                let mut current_ns = ns_stack.last().cloned().unwrap_or_default();
                let mut regular_attrs: Vec<(String, String, String)> = Vec::new();

                for attr_res in e.attributes() {
                    let attr = attr_res
                        .map_err(|err| FirmaError::Xml(format!("XML attr error: {err}")))?;
                    let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                    let val = attr
                        .unescape_value()
                        .map_err(|err| FirmaError::Xml(format!("XML unescape error: {err}")))?
                        .into_owned();
                    if key == "xmlns" {
                        current_ns.insert(String::new(), val);
                    } else if let Some(ns_prefix) = key.strip_prefix("xmlns:") {
                        current_ns.insert(ns_prefix.to_string(), val);
                    } else {
                        let (apfx, alocal) = split_qname(&key);
                        regular_attrs.push((apfx.to_string(), alocal.to_string(), val));
                    }
                }

                // Enveloped signature transform: skip <ds:Signature> subtree
                if strip_ds_signatures && local == "Signature" {
                    let elem_ns = current_ns.get(prefix).map(|s| s.as_str()).unwrap_or("");
                    if elem_ns == NS_DS {
                        skip_depth = 1;
                        continue;
                    }
                }

                let mut rendered_ns = rendered_stack.last().cloned().unwrap_or_default();
                write_c14n_start_tag(
                    &mut out,
                    &qname,
                    prefix,
                    &current_ns,
                    &mut rendered_ns,
                    &regular_attrs,
                    inclusive,
                );

                ns_stack.push(current_ns);
                rendered_stack.push(rendered_ns);
                elem_depth += 1;
            }
            Event::Empty(e) => {
                if skip_depth > 0 {
                    continue;
                }
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let (prefix, local) = split_qname(&qname);

                let mut current_ns = ns_stack.last().cloned().unwrap_or_default();
                let mut regular_attrs: Vec<(String, String, String)> = Vec::new();

                for attr_res in e.attributes() {
                    let attr = attr_res
                        .map_err(|err| FirmaError::Xml(format!("XML attr error: {err}")))?;
                    let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                    let val = attr
                        .unescape_value()
                        .map_err(|err| FirmaError::Xml(format!("XML unescape error: {err}")))?
                        .into_owned();
                    if key == "xmlns" {
                        current_ns.insert(String::new(), val);
                    } else if let Some(ns_prefix) = key.strip_prefix("xmlns:") {
                        current_ns.insert(ns_prefix.to_string(), val);
                    } else {
                        let (apfx, alocal) = split_qname(&key);
                        regular_attrs.push((apfx.to_string(), alocal.to_string(), val));
                    }
                }

                if strip_ds_signatures && local == "Signature" {
                    let elem_ns = current_ns.get(prefix).map(|s| s.as_str()).unwrap_or("");
                    if elem_ns == NS_DS {
                        continue;
                    }
                }

                let mut rendered_ns = rendered_stack.last().cloned().unwrap_or_default();
                write_c14n_start_tag(
                    &mut out,
                    &qname,
                    prefix,
                    &current_ns,
                    &mut rendered_ns,
                    &regular_attrs,
                    inclusive,
                );
                // C14N expands empty elements <foo/> to <foo></foo>
                out.extend_from_slice(b"</");
                out.extend_from_slice(qname.as_bytes());
                out.push(b'>');
            }
            Event::End(e) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                out.extend_from_slice(b"</");
                out.extend_from_slice(qname.as_bytes());
                out.push(b'>');
                ns_stack.pop();
                rendered_stack.pop();
                elem_depth = elem_depth.saturating_sub(1);
            }
            Event::Text(e) => {
                if skip_depth > 0 || elem_depth == 0 {
                    continue;
                }
                let text = e
                    .unescape()
                    .map_err(|err| FirmaError::Xml(format!("XML text unescape error: {err}")))?;
                write_c14n_text(&mut out, &text);
            }
            Event::CData(e) => {
                if skip_depth > 0 || elem_depth == 0 {
                    continue;
                }
                let text = String::from_utf8_lossy(e.as_ref());
                write_c14n_text(&mut out, &text);
            }
        }
    }

    Ok(out)
}

fn write_c14n_start_tag(
    out: &mut Vec<u8>,
    qname: &str,
    elem_prefix: &str,
    current_ns: &BTreeMap<String, String>,
    rendered_ns: &mut BTreeMap<String, String>,
    regular_attrs: &[(String, String, String)],
    inclusive: bool,
) {
    out.push(b'<');
    out.extend_from_slice(qname.as_bytes());

    // Exclusive C14N emits only visibly utilized prefixes; Inclusive C14N emits all in-scope prefixes
    let mut utilized: BTreeSet<&str> = BTreeSet::new();
    if inclusive {
        for pfx in current_ns.keys() {
            utilized.insert(pfx.as_str());
        }
        utilized.insert(elem_prefix);
    } else {
        utilized.insert(elem_prefix);
        for (apfx, _, _) in regular_attrs {
            if !apfx.is_empty() && apfx != "xml" {
                utilized.insert(apfx.as_str());
            }
        }
    }

    // Emit needed namespace declarations sorted lexicographically by prefix ("" comes first -> xmlns)
    let mut ns_to_emit: Vec<(&str, &str)> = Vec::new();
    for pfx in utilized {
        let cur_uri = current_ns.get(pfx).map(|s| s.as_str()).unwrap_or("");
        let prev_uri = rendered_ns.get(pfx).map(|s| s.as_str());
        if pfx.is_empty() {
            // Default namespace: emit if non-empty and different, or if previously non-empty and now empty
            match prev_uri {
                None if !cur_uri.is_empty() => {
                    ns_to_emit.push(("", cur_uri));
                    rendered_ns.insert(String::new(), cur_uri.to_string());
                }
                Some(prev) if prev != cur_uri => {
                    ns_to_emit.push(("", cur_uri));
                    rendered_ns.insert(String::new(), cur_uri.to_string());
                }
                _ => {}
            }
        } else if !cur_uri.is_empty() && prev_uri != Some(cur_uri) {
            ns_to_emit.push((pfx, cur_uri));
            rendered_ns.insert(pfx.to_string(), cur_uri.to_string());
        }
    }
    ns_to_emit.sort_by(|a, b| a.0.cmp(b.0));

    for (pfx, uri) in ns_to_emit {
        if pfx.is_empty() {
            out.extend_from_slice(b" xmlns=\"");
        } else {
            out.extend_from_slice(b" xmlns:");
            out.extend_from_slice(pfx.as_bytes());
            out.extend_from_slice(b"=\"");
        }
        write_c14n_attr_value(out, uri);
        out.push(b'"');
    }

    // Sort regular attributes by (namespace_uri, local_name)
    let mut sorted_attrs: Vec<(&str, &str, &str, &str)> = regular_attrs
        .iter()
        .map(|(apfx, alocal, aval)| {
            let uri = if apfx.is_empty() {
                ""
            } else if apfx == "xml" {
                "http://www.w3.org/XML/1998/namespace"
            } else {
                current_ns.get(apfx).map(|s| s.as_str()).unwrap_or("")
            };
            (uri, alocal.as_str(), apfx.as_str(), aval.as_str())
        })
        .collect();
    sorted_attrs.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));

    for (_, alocal, apfx, aval) in sorted_attrs {
        out.push(b' ');
        if !apfx.is_empty() {
            out.extend_from_slice(apfx.as_bytes());
            out.push(b':');
        }
        out.extend_from_slice(alocal.as_bytes());
        out.extend_from_slice(b"=\"");
        write_c14n_attr_value(out, aval);
        out.push(b'"');
    }

    out.push(b'>');
}

fn split_qname(qname: &str) -> (&str, &str) {
    match qname.split_once(':') {
        Some((p, l)) => (p, l),
        None => ("", qname),
    }
}

fn normalize_line_endings(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push(b'\n');
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    out
}

fn write_c14n_text(out: &mut Vec<u8>, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '>' => out.extend_from_slice(b"&gt;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

fn write_c14n_attr_value(out: &mut Vec<u8>, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '"' => out.extend_from_slice(b"&quot;"),
            '\t' => out.extend_from_slice(b"&#x9;"),
            '\n' => out.extend_from_slice(b"&#xA;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

// ============================================================================
// XAdES-B-LTA Core Signature Builder
// ============================================================================

/// Build a complete ETSI XAdES-B-LTA `<ds:Signature>` XML element.
pub async fn build_xades_lta_signature(
    references: &[XadesReference],
    signer: &dyn CryptoSigner,
    opts: &XadesSignOptions,
) -> Result<String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let sig_id = opts
        .signature_id
        .clone()
        .unwrap_or_else(|| format!("id-{}", uuid::Uuid::new_v4().simple()));
    let signed_props_id = format!("xades-{sig_id}");
    let sig_value_id = format!("value-{sig_id}");
    let key_info_id = format!("keyinfo-{sig_id}");

    let signer_cert_der = signer.certificate_der();
    let signer_cert = Certificate::from_der(signer_cert_der)
        .map_err(|e| FirmaError::Certificate(format!("Invalid signer X.509 certificate: {e}")))?;

    let cert_digest_b64 = b64.encode(Sha256::digest(signer_cert_der));
    let issuer_serial_v2_b64 = b64.encode(encode_issuer_serial_v2(&signer_cert)?);
    let signing_time = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

    // 1. Build <xades:SignedProperties>
    let mut signed_sig_props = format!(
        "<xades:SigningTime>{signing_time}</xades:SigningTime>\
         <xades:SigningCertificateV2>\
           <xades:Cert>\
             <xades:CertDigest>\
               <ds:DigestMethod Algorithm=\"{ALG_SHA256}\"></ds:DigestMethod>\
               <ds:DigestValue>{cert_digest_b64}</ds:DigestValue>\
             </xades:CertDigest>\
             <xades:IssuerSerialV2>{issuer_serial_v2_b64}</xades:IssuerSerialV2>\
           </xades:Cert>\
         </xades:SigningCertificateV2>"
    );

    if opts.hacienda_epes_policy {
        signed_sig_props.push_str(&format!(
            "<xades:SignaturePolicyIdentifier>\
               <xades:SignaturePolicyId>\
                 <xades:SigPolicyId>\
                   <xades:Identifier>{HACIENDA_POLICY_URL}</xades:Identifier>\
                 </xades:SigPolicyId>\
                 <xades:SigPolicyHash>\
                   <ds:DigestMethod Algorithm=\"{ALG_SHA256}\"></ds:DigestMethod>\
                   <ds:DigestValue>{HACIENDA_POLICY_SHA256_B64}</ds:DigestValue>\
                 </xades:SigPolicyHash>\
               </xades:SignaturePolicyId>\
             </xades:SignaturePolicyIdentifier>"
        ));
    }

    if let Some(loc) = opts.location.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        signed_sig_props.push_str(&format!(
            "<xades:SignatureProductionPlaceV2><xades:CountryName>{}</xades:CountryName></xades:SignatureProductionPlaceV2>",
            xml_escape(loc)
        ));
    }

    if let Some(reason) = opts.reason.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        signed_sig_props.push_str(&format!(
            "<xades:SignerRoleV2><xades:ClaimedRoles><xades:ClaimedRole>{}</xades:ClaimedRole></xades:ClaimedRoles></xades:SignerRoleV2>",
            xml_escape(reason)
        ));
    }

    let signed_props_xml = format!(
        "<xades:SignedProperties xmlns:ds=\"{NS_DS}\" xmlns:xades=\"{NS_XADES}\" Id=\"{signed_props_id}\">\
           <xades:SignedSignatureProperties>{signed_sig_props}</xades:SignedSignatureProperties>\
         </xades:SignedProperties>"
    );

    let signed_props_c14n = exc_c14n(signed_props_xml.as_bytes(), false)?;
    let signed_props_digest_b64 = b64.encode(Sha256::digest(&signed_props_c14n));

    // 2. Build <ds:SignedInfo>
    let mut refs_xml = String::new();
    for r in references {
        let id_attr = r
            .id
            .as_deref()
            .map(|id| format!(" Id=\"{}\"", xml_escape(id)))
            .unwrap_or_default();
        let type_attr = r
            .ref_type
            .as_deref()
            .map(|t| format!(" Type=\"{}\"", xml_escape(t)))
            .unwrap_or_default();
        let transforms_xml = if r.transforms.is_empty() {
            String::new()
        } else {
            let mut t = String::from("<ds:Transforms>");
            for alg in &r.transforms {
                t.push_str(&format!(
                    "<ds:Transform Algorithm=\"{}\"></ds:Transform>",
                    xml_escape(alg)
                ));
            }
            t.push_str("</ds:Transforms>");
            t
        };
        let digest_b64 = b64.encode(&r.digest_sha256);
        refs_xml.push_str(&format!(
            "<ds:Reference{id_attr}{type_attr} URI=\"{}\">\
               {transforms_xml}\
               <ds:DigestMethod Algorithm=\"{ALG_SHA256}\"></ds:DigestMethod>\
               <ds:DigestValue>{digest_b64}</ds:DigestValue>\
             </ds:Reference>",
            xml_escape(&r.uri)
        ));
    }

    // Add SignedProperties reference
    refs_xml.push_str(&format!(
        "<ds:Reference Type=\"{TYPE_SIGNED_PROPERTIES}\" URI=\"#{signed_props_id}\">\
           <ds:Transforms>\
             <ds:Transform Algorithm=\"{ALG_EXC_C14N}\"></ds:Transform>\
           </ds:Transforms>\
           <ds:DigestMethod Algorithm=\"{ALG_SHA256}\"></ds:DigestMethod>\
           <ds:DigestValue>{signed_props_digest_b64}</ds:DigestValue>\
         </ds:Reference>"
    ));

    let c14n_alg = if opts.use_inclusive_c14n {
        ALG_INC_C14N
    } else {
        ALG_EXC_C14N
    };
    let signed_info_xml = format!(
        "<ds:SignedInfo xmlns:ds=\"{NS_DS}\">\
           <ds:CanonicalizationMethod Algorithm=\"{c14n_alg}\"></ds:CanonicalizationMethod>\
           <ds:SignatureMethod Algorithm=\"{ALG_RSA_SHA256}\"></ds:SignatureMethod>\
           {refs_xml}\
         </ds:SignedInfo>"
    );

    let signed_info_c14n = if opts.use_inclusive_c14n {
        inclusive_c14n_with_context(signed_info_xml.as_bytes(), false, &BTreeMap::new())?
    } else {
        exc_c14n(signed_info_xml.as_bytes(), false)?
    };
    let signed_info_digest = Sha256::digest(&signed_info_c14n);

    // 3. Sign digest on smart card (PKCS#11 CKM_RSA_PKCS + DigestInfo)
    let sig_bytes = signer
        .sign_hash(&signed_info_digest)
        .map_err(|e| FirmaError::Pkcs11(format!("Smart card signing failed: {e}")))?;
    let sig_val_b64 = b64.encode(&sig_bytes);

    let sig_value_xml = format!(
        "<ds:SignatureValue xmlns:ds=\"{NS_DS}\" Id=\"{sig_value_id}\">{sig_val_b64}</ds:SignatureValue>"
    );
    let sig_value_c14n = exc_c14n(sig_value_xml.as_bytes(), false)?;

    // 4. Build <ds:KeyInfo> with full certificate chain
    let mut certs_xml = String::new();
    for cert_der in signer.certificate_chain_der() {
        certs_xml.push_str(&format!(
            "<ds:X509Certificate>{}</ds:X509Certificate>",
            b64.encode(cert_der)
        ));
    }
    let key_info_xml = format!(
        "<ds:KeyInfo xmlns:ds=\"{NS_DS}\" Id=\"{key_info_id}\"><ds:X509Data>{certs_xml}</ds:X509Data></ds:KeyInfo>"
    );
    let key_info_c14n = exc_c14n(key_info_xml.as_bytes(), false)?;

    // 5. Build <xades:UnsignedProperties> for XAdES-B-T -> LT -> LTA
    let unsigned_props_xml = if opts.enable_lta {
        let tsa = TsaClient::new(&opts.tsa_url);

        // 5a. SignatureTimeStamp (XAdES-B-T): timestamp SHA-256(ExcC14N(SignatureValue))
        let sig_ts_hash = Sha256::digest(&sig_value_c14n);
        let sig_tst_der = tsa
            .timestamp(&sig_ts_hash)
            .await
            .map_err(|e| FirmaError::Tsa(format!("BCCR TSA SignatureTimeStamp failed: {e}")))?;
        let sig_tst_b64 = b64.encode(&sig_tst_der);
        let sig_ts_id = format!("TS-{}", uuid::Uuid::new_v4().simple());
        let sig_ts_xml = format!(
            "<xades:SignatureTimeStamp xmlns:ds=\"{NS_DS}\" xmlns:xades=\"{NS_XADES}\" Id=\"{sig_ts_id}\">\
               <ds:CanonicalizationMethod Algorithm=\"{ALG_EXC_C14N}\"></ds:CanonicalizationMethod>\
               <xades:EncapsulatedTimeStamp>{sig_tst_b64}</xades:EncapsulatedTimeStamp>\
             </xades:SignatureTimeStamp>"
        );
        let sig_ts_c14n = exc_c14n(sig_ts_xml.as_bytes(), false)?;

        // 5b. Collect LTV certs + CRLs/OCSP for BOTH signer chain AND TSA chain (XAdES-B-LT)
        let signer_chain_certs: Vec<Certificate> = signer
            .certificate_chain_der()
            .into_iter()
            .filter_map(|der| Certificate::from_der(der).ok())
            .collect();
        let tsa_chain_certs = extract_tsa_chain_certs(&sig_tst_der, &opts.ca_pool);

        let mut dss_builder = DssBuilder::new();
        let ocsp_client = OcspClient::new();
        let crl_client = CrlClient::new();

        if !signer_chain_certs.is_empty() {
            if let Err(e) = dss_builder
                .collect_validation_data(&signer_chain_certs, &ocsp_client, &crl_client)
                .await
            {
                tracing::warn!("Partial XAdES signer LTV collection warning: {e}");
            }
        }
        if !tsa_chain_certs.is_empty() {
            if let Err(e) = dss_builder
                .collect_validation_data(&tsa_chain_certs, &ocsp_client, &crl_client)
                .await
            {
                tracing::warn!("Partial XAdES TSA LTV collection warning: {e}");
            }
        }

        let mut cert_values_inner = String::new();
        let mut seen_xades_certs = std::collections::HashSet::new();
        for c_der in signer.certificate_chain_der().into_iter().skip(1) {
            if seen_xades_certs.insert(c_der.to_vec()) {
                cert_values_inner.push_str(&format!(
                    "<xades:EncapsulatedX509Certificate>{}</xades:EncapsulatedX509Certificate>",
                    b64.encode(c_der)
                ));
            }
        }
        for c in &tsa_chain_certs {
            if let Ok(c_der) = c.to_der() {
                if seen_xades_certs.insert(c_der.clone()) {
                    cert_values_inner.push_str(&format!(
                        "<xades:EncapsulatedX509Certificate>{}</xades:EncapsulatedX509Certificate>",
                        b64.encode(&c_der)
                    ));
                }
            }
        }
        for cert_der in &dss_builder.certificates {
            if seen_xades_certs.insert(cert_der.clone()) {
                cert_values_inner.push_str(&format!(
                    "<xades:EncapsulatedX509Certificate>{}</xades:EncapsulatedX509Certificate>",
                    b64.encode(cert_der)
                ));
            }
        }
        let cert_values_xml = if cert_values_inner.is_empty() {
            String::new()
        } else {
            format!(
                "<xades:CertificateValues xmlns:xades=\"{NS_XADES}\">{cert_values_inner}</xades:CertificateValues>"
            )
        };

        let mut rev_values_inner = String::new();
        if !dss_builder.crls.is_empty() {
            rev_values_inner.push_str("<xades:CRLValues>");
            for crl_der in &dss_builder.crls {
                rev_values_inner.push_str(&format!(
                    "<xades:EncapsulatedCRLValue>{}</xades:EncapsulatedCRLValue>",
                    b64.encode(crl_der)
                ));
            }
            rev_values_inner.push_str("</xades:CRLValues>");
        }
        if !dss_builder.ocsp_responses.is_empty() {
            rev_values_inner.push_str("<xades:OCSPValues>");
            for ocsp_der in &dss_builder.ocsp_responses {
                rev_values_inner.push_str(&format!(
                    "<xades:EncapsulatedOCSPValue>{}</xades:EncapsulatedOCSPValue>",
                    b64.encode(ocsp_der)
                ));
            }
            rev_values_inner.push_str("</xades:OCSPValues>");
        }
        let rev_values_xml = if rev_values_inner.is_empty() {
            String::new()
        } else {
            format!(
                "<xades:RevocationValues xmlns:xades=\"{NS_XADES}\">{rev_values_inner}</xades:RevocationValues>"
            )
        };

        // 5c. ArchiveTimeStamp (XAdES-B-LTA, ETSI EN 319 132-1 §5.5.2.2)
        let mut archive_hasher = Sha256::new();
        for r in references {
            if let Some(ref bytes) = r.archive_bytes {
                archive_hasher.update(bytes);
            }
        }
        archive_hasher.update(&signed_info_c14n);
        archive_hasher.update(&sig_value_c14n);
        archive_hasher.update(&key_info_c14n);
        archive_hasher.update(&sig_ts_c14n);
        if !cert_values_xml.is_empty() {
            archive_hasher.update(exc_c14n(cert_values_xml.as_bytes(), false)?);
        }
        if !rev_values_xml.is_empty() {
            archive_hasher.update(exc_c14n(rev_values_xml.as_bytes(), false)?);
        }
        let archive_digest = archive_hasher.finalize();
        let archive_tst_der = tsa
            .timestamp(&archive_digest)
            .await
            .map_err(|e| FirmaError::Tsa(format!("BCCR TSA ArchiveTimeStamp failed: {e}")))?;
        let archive_tst_b64 = b64.encode(&archive_tst_der);
        let ats_id = format!("ATS-{}", uuid::Uuid::new_v4().simple());

        format!(
            "<xades:UnsignedProperties>\
               <xades:UnsignedSignatureProperties>\
                 {sig_ts_xml}\
                 {cert_values_xml}\
                 {rev_values_xml}\
                 <xades141:ArchiveTimeStamp xmlns:xades141=\"{NS_XADES141}\" Id=\"{ats_id}\">\
                   <ds:CanonicalizationMethod Algorithm=\"{ALG_EXC_C14N}\"></ds:CanonicalizationMethod>\
                   <xades:EncapsulatedTimeStamp>{archive_tst_b64}</xades:EncapsulatedTimeStamp>\
                 </xades141:ArchiveTimeStamp>\
               </xades:UnsignedSignatureProperties>\
             </xades:UnsignedProperties>"
        )
    } else {
        String::new()
    };

    // 6. Assemble complete <ds:Signature>
    let extra_objs: String = opts.extra_objects.join("");
    let signature_xml = format!(
        "<ds:Signature xmlns:ds=\"{NS_DS}\" Id=\"{sig_id}\">\
           {signed_info_xml}\
           {sig_value_xml}\
           {key_info_xml}\
           <ds:Object>\
             <xades:QualifyingProperties xmlns:xades=\"{NS_XADES}\" Target=\"#{sig_id}\">\
               {signed_props_xml}\
               {unsigned_props_xml}\
             </xades:QualifyingProperties>\
           </ds:Object>\
           {extra_objs}\
         </ds:Signature>"
    );

    Ok(signature_xml)
}

/// Encode RFC 5035 `IssuerSerial` DER for XAdES `SigningCertificateV2/IssuerSerialV2`:
/// `SEQUENCE { issuer SEQUENCE { [4] EXPLICIT Name }, serialNumber INTEGER }`.
fn encode_issuer_serial_v2(cert: &Certificate) -> Result<Vec<u8>> {
    let issuer_der = cert
        .tbs_certificate
        .issuer
        .to_der()
        .map_err(|e| FirmaError::Certificate(format!("Failed to encode issuer DN: {e}")))?;
    let serial_der = cert
        .tbs_certificate
        .serial_number
        .to_der()
        .map_err(|e| FirmaError::Certificate(format!("Failed to encode serial number: {e}")))?;

    // [4] EXPLICIT Name (directoryName in GeneralName)
    let dir_name = wrap_der_tlv(0xA4, &issuer_der);
    // GeneralNames ::= SEQUENCE OF GeneralName
    let general_names = wrap_der_tlv(0x30, &dir_name);
    // IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber }
    let mut seq_body = Vec::with_capacity(general_names.len() + serial_der.len());
    seq_body.extend_from_slice(&general_names);
    seq_body.extend_from_slice(&serial_der);
    Ok(wrap_der_tlv(0x30, &seq_body))
}

fn wrap_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(body);
    out
}

// ============================================================================
// Enveloped XML Signer (`.xml`)
// ============================================================================

/// Sign any UTF-8 XML document with a native enveloped XAdES-B-LTA signature.
/// Inserts `<ds:Signature>` cleanly right before the closing root element tag.
pub async fn sign_xml_enveloped(
    xml_bytes: &[u8],
    signer: &dyn CryptoSigner,
    opts: &XadesSignOptions,
) -> Result<Vec<u8>> {
    let xml_str = std::str::from_utf8(xml_bytes)
        .map_err(|_| FirmaError::Xml("XML file must be valid UTF-8".into()))?;

    // Auto-detect Costa Rica Ministerio de Hacienda electronic receipts (XAdES-EPES policy)
    let mut effective_opts = opts.clone();
    if let Some(root_local) = detect_xml_root_local_name(xml_str) {
        if HACIENDA_ROOT_TAGS.contains(&root_local.as_str()) {
            effective_opts.hacienda_epes_policy = true;
        }
    }

    // Compute enveloped-signature + Exc-C14N digest over the document (stripping any existing <ds:Signature>)
    let doc_c14n = exc_c14n(xml_bytes, true)?;
    let doc_digest = Sha256::digest(&doc_c14n).to_vec();

    let reference = XadesReference {
        id: Some(format!("r-id-{}", uuid::Uuid::new_v4().simple())),
        uri: String::new(),
        ref_type: None,
        transforms: vec![ALG_ENVELOPED_SIG.to_string(), ALG_EXC_C14N.to_string()],
        digest_sha256: doc_digest,
        archive_bytes: Some(doc_c14n),
    };

    let sig_xml = build_xades_lta_signature(&[reference], signer, &effective_opts).await?;

    // Find the last closing tag `</...>` of the root element and insert `<ds:Signature>` before it
    let insert_pos = xml_str
        .rfind("</")
        .ok_or_else(|| FirmaError::Xml("Could not locate closing root element tag in XML".into()))?;

    let mut out = String::with_capacity(xml_str.len() + sig_xml.len() + 2);
    out.push_str(&xml_str[..insert_pos]);
    out.push_str(&sig_xml);
    out.push_str(&xml_str[insert_pos..]);
    Ok(out.into_bytes())
}

// ============================================================================
// XAdES Signature Verifier (shared across .xml, ODF, OOXML, ASiC-E)
// ============================================================================

/// Verify all enveloped XAdES signatures inside a standalone `.xml` document.
pub fn verify_xml_enveloped(
    xml_bytes: &[u8],
    ca_pool: &[(String, Vec<u8>)],
) -> Result<Vec<XadesSignatureInfo>> {
    verify_xades_signatures_in_xml(xml_bytes, ca_pool, &|uri| {
        if uri.is_empty() {
            exc_c14n(xml_bytes, true).ok()
        } else {
            None
        }
    })
}

/// Extract and cryptographically verify all `<ds:Signature>` elements inside an XML document.
/// `external_resolver` resolves external URIs (e.g. ZIP entries in ODF/OOXML/ASiC-E or `""` for enveloped XML).
pub fn verify_xades_signatures_in_xml(
    xml_bytes: &[u8],
    ca_pool: &[(String, Vec<u8>)],
    external_resolver: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Result<Vec<XadesSignatureInfo>> {
    let xml_str = match std::str::from_utf8(xml_bytes) {
        Ok(s) => s,
        Err(_) => return Ok(Vec::new()),
    };

    let sig_blocks = extract_elements_by_local_name(xml_str, "Signature");
    let mut results = Vec::new();

    for (idx, sig_xml) in sig_blocks.iter().enumerate() {
        let sig_id = extract_attr_value(sig_xml, "Id")
            .unwrap_or_else(|| format!("XAdES_{}", idx + 1));

        // 1. Extract signer certificate (first X509Certificate inside KeyInfo)
        let b64 = base64::engine::general_purpose::STANDARD;
        let cert_b64_list = extract_element_texts(sig_xml, "X509Certificate");
        let parsed_certs: Vec<(Vec<u8>, Certificate)> = cert_b64_list
            .iter()
            .filter_map(|txt| {
                let clean: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
                let der = b64.decode(clean).ok()?;
                let cert = Certificate::from_der(&der).ok()?;
                Some((der, cert))
            })
            .collect();

        // Pick the leaf (non-CA) certificate if multiple are in X509Data
        let leaf = parsed_certs
            .iter()
            .find(|(_, c)| {
                let subj = c.tbs_certificate.subject.to_string().to_uppercase();
                !subj.contains("CA ") && !subj.contains("RAIZ")
            })
            .or_else(|| parsed_certs.first());

        let (signer_name, signer_id, cert_valid, chain_trusted, trust_anchor, is_hacienda_atv, pub_key_opt) =
            if let Some((leaf_der, cert)) = leaf {
                let subject = cert.tbs_certificate.subject.to_string();
                let issuer_upper = cert.tbs_certificate.issuer.to_string().to_uppercase();
                let cn = extract_cn(&subject);
                let serial_id = extract_serial_id(&subject);

                let now_unix = Utc::now().timestamp() as u64;
                let nb = cert.tbs_certificate.validity.not_before.to_unix_duration().as_secs();
                let na = cert.tbs_certificate.validity.not_after.to_unix_duration().as_secs();
                let valid_now = now_unix >= nb && now_unix <= na;

                // Combine embedded certs + local CA pool to verify chain reaches CA RAIZ NACIONAL
                let mut pool = ca_pool.to_vec();
                for (der, c) in &parsed_certs {
                    pool.push((c.tbs_certificate.subject.to_string(), der.clone()));
                }
                let chain = resolve_issuer_chain(leaf_der, &pool);
                let mut anchor: Option<String> = None;
                for c_der in &chain {
                    if let Ok(c) = Certificate::from_der(c_der) {
                        let s = c.tbs_certificate.subject.to_string();
                        if s.to_uppercase().contains("CA RAIZ NACIONAL") {
                            anchor = extract_cn(&s).or(Some(s));
                            break;
                        }
                    }
                }
                let trusted = anchor.is_some();
                let hacienda_atv = !trusted
                    && issuer_upper.contains("MINISTERIO DE HACIENDA")
                    && issuer_upper.contains("DGT");

                let spki_der = cert.tbs_certificate.subject_public_key_info.to_der().ok();
                let pk = spki_der.and_then(|d| RsaPublicKey::from_public_key_der(&d).ok());

                (cn, serial_id, valid_now, trusted, anchor, hacienda_atv, pk)
            } else {
                (None, None, false, false, None, false, None)
            };

        // 2. Verify RSA signature over C14N(<SignedInfo>) — supports both Exc-C14N and Inclusive C14N (Word/GAUDI)
        let signed_info_xml = extract_elements_by_local_name(sig_xml, "SignedInfo")
            .into_iter()
            .next();
        let sig_value_b64 = extract_element_texts(sig_xml, "SignatureValue")
            .into_iter()
            .next();

        // Collect full ancestor namespaces from the enclosing XML document up to <Signature> + <Signature>'s own namespaces
        let mut root_ns = extract_ancestor_namespaces_for_signature(xml_str, &sig_id);
        for (k, v) in extract_root_namespaces(sig_xml) {
            root_ns.insert(k, v);
        }
        let mut crypto_sig_ok = false;
        if let (Some(si_xml), Some(sv_b64), Some(pk)) =
            (&signed_info_xml, &sig_value_b64, &pub_key_opt)
        {
            let sig_method_alg = extract_elements_by_local_name(si_xml, "SignatureMethod")
                .into_iter()
                .next()
                .and_then(|el| extract_attr_value(&el, "Algorithm"))
                .unwrap_or_else(|| ALG_RSA_SHA256.to_string());
            let clean_sv: String = sv_b64.chars().filter(|c| !c.is_whitespace()).collect();
            if let Ok(sv_bytes) = b64.decode(clean_sv) {
                if let Ok(rsa_sig) = RsaSignature::try_from(sv_bytes.as_slice()) {
                    let use_exc = si_xml.contains("xml-exc-c14n");
                    let primary = if use_exc {
                        exc_c14n_with_context(si_xml.as_bytes(), false, &root_ns)
                    } else {
                        inclusive_c14n_with_context(si_xml.as_bytes(), false, &root_ns)
                    };
                    if let Ok(c14n) = primary {
                        crypto_sig_ok = verify_rsa_by_alg(pk, &sig_method_alg, &c14n, &rsa_sig);
                    }
                    // Fallback to alternate C14N mode if XML inherited outer default namespace
                    if !crypto_sig_ok {
                        let alt = if use_exc {
                            inclusive_c14n_with_context(si_xml.as_bytes(), false, &root_ns)
                        } else {
                            exc_c14n_with_context(si_xml.as_bytes(), false, &root_ns)
                        };
                        if let Ok(c14n) = alt {
                            crypto_sig_ok = verify_rsa_by_alg(pk, &sig_method_alg, &c14n, &rsa_sig);
                        }
                    }
                }
            }
        }

        // 3. Verify reference digests (supports SHA-1, SHA-256, SHA-384, SHA-512)
        let mut refs_ok = signed_info_xml.is_some();
        if let Some(ref si_xml) = signed_info_xml {
            let ref_blocks = extract_elements_by_local_name(si_xml, "Reference");
            if ref_blocks.is_empty() {
                refs_ok = false;
            }
            for ref_xml in &ref_blocks {
                let uri = extract_attr_value(ref_xml, "URI").unwrap_or_default();
                let digest_alg = extract_elements_by_local_name(ref_xml, "DigestMethod")
                    .into_iter()
                    .next()
                    .and_then(|el| extract_attr_value(&el, "Algorithm"))
                    .unwrap_or_else(|| ALG_SHA256.to_string());
                let expected_b64 = extract_element_texts(ref_xml, "DigestValue")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let expected_clean: String =
                    expected_b64.chars().filter(|c| !c.is_whitespace()).collect();

                let mut matched = false;
                if let Some(target_id) = uri.strip_prefix('#') {
                    if let Some(frag) = find_element_by_id(sig_xml, target_id)
                        .or_else(|| find_element_by_id(xml_str, target_id))
                    {
                        let full_ancestors = extract_ancestor_namespaces_for_id(xml_str, target_id);
                        let candidates = [
                            exc_c14n_with_context(frag.as_bytes(), false, &full_ancestors).ok(),
                            inclusive_c14n_with_context(frag.as_bytes(), false, &full_ancestors).ok(),
                            exc_c14n_with_context(frag.as_bytes(), false, &root_ns).ok(),
                            inclusive_c14n_with_context(frag.as_bytes(), false, &root_ns).ok(),
                        ];
                        for cand in candidates.into_iter().flatten() {
                            if b64.encode(compute_digest_by_alg(&digest_alg, &cand)) == expected_clean {
                                matched = true;
                                break;
                            }
                        }
                    }
                } else if uri.is_empty() {
                    // Enveloped XML reference (URI=""): try both Exc-C14N and Inclusive C14N
                    let candidates = [
                        exc_c14n(xml_bytes, true).ok(),
                        inclusive_c14n_with_context(xml_bytes, true, &BTreeMap::new()).ok(),
                    ];
                    for cand in candidates.into_iter().flatten() {
                        if b64.encode(compute_digest_by_alg(&digest_alg, &cand)) == expected_clean {
                            matched = true;
                            break;
                        }
                    }
                } else if let Some(data) = external_resolver(&uri) {
                    matched = b64.encode(compute_digest_by_alg(&digest_alg, &data)) == expected_clean;
                }

                if !matched {
                    refs_ok = false;
                }
            }
        }

        let integrity_ok = crypto_sig_ok && refs_ok;

        // 4. Extract XAdES metadata (SigningTime, ClaimedRole/Reason, Timestamps, LTV level)
        let signing_time = extract_element_texts(sig_xml, "SigningTime")
            .into_iter()
            .next();
        let reason = extract_element_texts(sig_xml, "ClaimedRole")
            .into_iter()
            .next()
            .or_else(|| {
                extract_element_texts(sig_xml, "SignatureComments")
                    .into_iter()
                    .next()
                    .filter(|s| !s.trim().is_empty())
            });

        let has_sig_ts = !extract_elements_by_local_name(sig_xml, "SignatureTimeStamp").is_empty();
        let has_ltv = !extract_elements_by_local_name(sig_xml, "CertificateValues").is_empty()
            || !extract_elements_by_local_name(sig_xml, "RevocationValues").is_empty();
        let has_ats = !extract_elements_by_local_name(sig_xml, "ArchiveTimeStamp").is_empty();

        let level = if has_ats {
            "XAdES-B-LTA"
        } else if has_ltv {
            "XAdES-B-LT"
        } else if has_sig_ts {
            "XAdES-B-T"
        } else {
            "XAdES-B-B"
        }
        .to_string();

        let timestamp_ok = has_sig_ts || has_ats;
        let is_valid_overall = integrity_ok && cert_valid && chain_trusted;

        results.push(XadesSignatureInfo {
            signature_id: sig_id,
            signer_name,
            signer_id,
            signing_time,
            reason,
            level,
            integrity_ok,
            cert_valid,
            chain_trusted,
            trust_anchor,
            is_hacienda_atv,
            timestamp_ok,
            is_valid_overall,
        });
    }

    Ok(results)
}

pub(crate) fn compute_digest_by_alg(alg: &str, data: &[u8]) -> Vec<u8> {
    if alg.ends_with("#sha1") {
        Sha1::digest(data).to_vec()
    } else if alg.ends_with("#sha384") {
        Sha384::digest(data).to_vec()
    } else if alg.ends_with("#sha512") {
        Sha512::digest(data).to_vec()
    } else {
        Sha256::digest(data).to_vec()
    }
}

fn verify_rsa_by_alg(pk: &RsaPublicKey, alg: &str, data: &[u8], sig: &RsaSignature) -> bool {
    if alg.ends_with("#rsa-sha1") {
        VerifyingKey::<Sha1>::new(pk.clone()).verify(data, sig).is_ok()
    } else if alg.ends_with("#rsa-sha384") {
        VerifyingKey::<Sha384>::new(pk.clone()).verify(data, sig).is_ok()
    } else if alg.ends_with("#rsa-sha512") {
        VerifyingKey::<Sha512>::new(pk.clone()).verify(data, sig).is_ok()
    } else {
        VerifyingKey::<Sha256>::new(pk.clone()).verify(data, sig).is_ok()
    }
}

fn detect_xml_root_local_name(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let (_, local) = split_qname(&qname);
                return Some(local.to_string());
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

fn extract_serial_id(dn: &str) -> Option<String> {
    for part in dn.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed
            .strip_prefix("SERIALNUMBER=")
            .or_else(|| trimmed.strip_prefix("2.5.4.5="))
        {
            return Some(val.trim().to_string());
        }
    }
    None
}

/// Collect in-scope namespaces from ancestor elements enclosing a `<Signature>` element.
fn extract_ancestor_namespaces_for_signature(xml: &str, sig_id: &str) -> BTreeMap<String, String> {
    let by_id = extract_ancestor_namespaces_for_id(xml, sig_id);
    if !by_id.is_empty() {
        return by_id;
    }
    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<BTreeMap<String, String>> = vec![BTreeMap::new()];
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) | Err(_) => break,
            Ok(Event::Start(e)) => {
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let (_, local) = split_qname(&qname);
                if local == "Signature" {
                    return stack.last().cloned().unwrap_or_default();
                }
                let mut cur = stack.last().cloned().unwrap_or_default();
                for a in e.attributes().flatten() {
                    let k = String::from_utf8_lossy(a.key.as_ref()).into_owned();
                    if let Ok(val) = a.unescape_value() {
                        let v = val.into_owned();
                        if k == "xmlns" {
                            cur.insert(String::new(), v);
                        } else if let Some(pfx) = k.strip_prefix("xmlns:") {
                            cur.insert(pfx.to_string(), v);
                        }
                    }
                }
                stack.push(cur);
            }
            Ok(Event::End(_)) => {
                if stack.len() > 1 {
                    stack.pop();
                }
            }
            _ => {}
        }
    }
    BTreeMap::new()
}

/// Collect all in-scope namespace declarations from ancestor elements up to the element with `Id == target_id`.
fn extract_ancestor_namespaces_for_id(xml: &str, target_id: &str) -> BTreeMap<String, String> {
    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<BTreeMap<String, String>> = vec![BTreeMap::new()];
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) | Err(_) => break,
            Ok(Event::Start(e)) => {
                let mut cur = stack.last().cloned().unwrap_or_default();
                let mut is_target = false;
                for a in e.attributes().flatten() {
                    let k = String::from_utf8_lossy(a.key.as_ref()).into_owned();
                    if let Ok(val) = a.unescape_value() {
                        let v = val.into_owned();
                        if k == "xmlns" {
                            cur.insert(String::new(), v);
                        } else if let Some(pfx) = k.strip_prefix("xmlns:") {
                            cur.insert(pfx.to_string(), v);
                        } else if (k == "Id" || k == "ID" || k == "id") && v == target_id {
                            is_target = true;
                        }
                    }
                }
                if is_target {
                    return stack.last().cloned().unwrap_or_default();
                }
                stack.push(cur);
            }
            Ok(Event::Empty(e)) => {
                let is_target = e.attributes().flatten().any(|a| {
                    let k = String::from_utf8_lossy(a.key.as_ref());
                    (k == "Id" || k == "ID" || k == "id")
                        && a.unescape_value().ok().as_deref() == Some(target_id)
                });
                if is_target {
                    return stack.last().cloned().unwrap_or_default();
                }
            }
            Ok(Event::End(_)) => {
                if stack.len() > 1 {
                    stack.pop();
                }
            }
            _ => {}
        }
    }
    BTreeMap::new()
}

/// Extract namespace declarations on the outermost element of an XML snippet.
fn extract_root_namespaces(xml: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                for attr in e.attributes().flatten() {
                    let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                    if let Ok(val) = attr.unescape_value() {
                        if key == "xmlns" {
                            map.insert(String::new(), val.into_owned());
                        } else if let Some(pfx) = key.strip_prefix("xmlns:") {
                            map.insert(pfx.to_string(), val.into_owned());
                        }
                    }
                }
                break;
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    map
}

/// Extract raw XML substrings of all top-level (non-nested) elements matching `local_name`.
pub(crate) fn extract_elements_by_local_name(xml: &str, target_local: &str) -> Vec<String> {
    let mut reader = Reader::from_str(xml);
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut capture_start: Option<usize> = None;
    let mut buf = Vec::new();

    loop {
        let pos_before = reader.buffer_position() as usize;
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) | Err(_) => break,
            Ok(Event::Start(e)) => {
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let (_, local) = split_qname(&qname);
                if capture_start.is_some() {
                    depth += 1;
                } else if local == target_local {
                    capture_start = Some(pos_before);
                    depth = 1;
                }
            }
            Ok(Event::Empty(e)) => {
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let (_, local) = split_qname(&qname);
                if capture_start.is_none() && local == target_local {
                    let pos_after = reader.buffer_position() as usize;
                    if pos_after <= xml.len() {
                        out.push(xml[pos_before..pos_after].to_string());
                    }
                }
            }
            Ok(Event::End(_)) => {
                if let Some(start) = capture_start {
                    depth -= 1;
                    if depth == 0 {
                        let pos_after = reader.buffer_position() as usize;
                        if pos_after <= xml.len() {
                            out.push(xml[start..pos_after].to_string());
                        }
                        capture_start = None;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Extract text content of all elements matching `target_local`.
pub(crate) fn extract_element_texts(xml: &str, target_local: &str) -> Vec<String> {
    let mut reader = Reader::from_str(xml);
    let mut out = Vec::new();
    let mut in_target = false;
    let mut current = String::new();
    let mut buf = Vec::new();

    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) | Err(_) => break,
            Ok(Event::Start(e)) => {
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let (_, local) = split_qname(&qname);
                if local == target_local {
                    in_target = true;
                    current.clear();
                }
            }
            Ok(Event::Text(e)) if in_target => {
                if let Ok(t) = e.unescape() {
                    current.push_str(&t);
                }
            }
            Ok(Event::End(e)) if in_target => {
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let (_, local) = split_qname(&qname);
                if local == target_local {
                    in_target = false;
                    out.push(std::mem::take(&mut current));
                }
            }
            _ => {}
        }
    }
    out
}

/// Find the first element in `xml` whose `Id` (or `ID` / `id`) attribute equals `target_id`.
fn find_element_by_id(xml: &str, target_id: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut capture_start: Option<usize> = None;
    let mut buf = Vec::new();

    loop {
        let pos_before = reader.buffer_position() as usize;
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) | Err(_) => break,
            Ok(Event::Start(e)) => {
                if capture_start.is_some() {
                    depth += 1;
                } else {
                    let has_id = e.attributes().flatten().any(|a| {
                        let k = String::from_utf8_lossy(a.key.as_ref());
                        (k == "Id" || k == "ID" || k == "id")
                            && a.unescape_value().ok().as_deref() == Some(target_id)
                    });
                    if has_id {
                        capture_start = Some(pos_before);
                        depth = 1;
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                if capture_start.is_none() {
                    let has_id = e.attributes().flatten().any(|a| {
                        let k = String::from_utf8_lossy(a.key.as_ref());
                        (k == "Id" || k == "ID" || k == "id")
                            && a.unescape_value().ok().as_deref() == Some(target_id)
                    });
                    if has_id {
                        let pos_after = reader.buffer_position() as usize;
                        return xml.get(pos_before..pos_after).map(str::to_string);
                    }
                }
            }
            Ok(Event::End(_)) => {
                if let Some(start) = capture_start {
                    depth -= 1;
                    if depth == 0 {
                        let pos_after = reader.buffer_position() as usize;
                        return xml.get(start..pos_after).map(str::to_string);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Extract an attribute value from the first element of an XML snippet.
fn extract_attr_value(xml: &str, attr_name: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                for a in e.attributes().flatten() {
                    let k = String::from_utf8_lossy(a.key.as_ref());
                    if k == attr_name {
                        return a.unescape_value().ok().map(|v| v.into_owned());
                    }
                }
                return None;
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exc_c14n_sorts_attrs_expands_empty_and_strips_comments() {
        let input = br#"<?xml version="1.0" encoding="UTF-8"?>
<!-- comment -->
<root xmlns:b="http://b.example" xmlns:a="http://a.example" z="1" a="2"><child b:k="v" a:k="v"/></root>"#;
        let out = exc_c14n(input, false).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert_eq!(
            s,
            r#"<root a="2" z="1"><child xmlns:a="http://a.example" xmlns:b="http://b.example" a:k="v" b:k="v"></child></root>"#
        );
    }

    #[test]
    fn exc_c14n_enveloped_strips_ds_signature() {
        let input = br#"<Factura><Total>100</Total><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo/></ds:Signature></Factura>"#;
        let out = exc_c14n(input, true).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "<Factura><Total>100</Total></Factura>");
    }
}
