//! Native container signers & verifiers for Costa Rica Firma Digital (BCCR / SINPE):
//! - OpenDocument Format (`.odt`, `.ods`, `.odp`) -> `META-INF/documentsignatures.xml` (XAdES-B-LTA)
//! - Office Open XML (`.docx`, `.xlsx`, `.pptx`) -> `_xmlsignatures/sigN.xml` (OOXML XAdES-B-LTA)
//!   + Optional visual Word signature line + monochrome PNG stamp (`SignatureInfoV1`) for `.docx`
//! - Official ETSI ASiC-E (`.asice`) -> wraps `.doc`, `.xls`, `.ppt`, images, and any arbitrary file.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::Path;

use base64::Engine;
use chrono::{FixedOffset, Utc};
use image::{ImageBuffer, Rgba};
use sha2::{Digest, Sha256};
use underskrift::crypto::traits::CryptoSigner;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{FirmaError, Result};
use crate::stamp::sanitize_reason;
use crate::xades::{
    build_xades_lta_signature, inclusive_c14n_with_context,
    verify_xades_signatures_in_xml, xml_escape, XadesReference, XadesSignOptions,
    XadesSignatureInfo, ALG_INC_C14N, ALG_RSA_SHA256, ALG_SHA256, NS_DS, NS_XADES,
    TYPE_SIGNED_PROPERTIES,
};
use der::{Decode, Encode};
use underskrift::ltv::{CrlClient, DssBuilder, OcspClient};
use underskrift::tsp::TsaClient;
use x509_cert::Certificate;

const ODF_SIG_PATH: &str = "META-INF/documentsignatures.xml";
const ASICE_MIMETYPE: &str = "application/vnd.etsi.asic-e+zip";
const OOXML_REL_ORIGIN: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin";
const OOXML_REL_SIG: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/signature";
const OOXML_CT_ORIGIN: &str =
    "application/vnd.openxmlformats-package.digital-signature-origin";
const OOXML_CT_XMLSIG: &str =
    "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml";
const OOXML_CT_RELS: &str = "application/vnd.openxmlformats-package.relationships+xml";

/// Supported document formats in Firmador Digital CR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentKind {
    Pdf,
    Xml,
    Odf,
    Docx,
    Ooxml,
    Asice,
    Generic,
}

impl DocumentKind {
    /// Detect format strictly from file extension (case-insensitive).
    pub fn from_path(path: &Path) -> Self {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        match ext.as_deref() {
            Some("pdf") => Self::Pdf,
            Some("xml") => Self::Xml,
            Some("odt" | "ods" | "odp") => Self::Odf,
            Some("docx") => Self::Docx,
            Some("xlsx" | "pptx") => Self::Ooxml,
            Some("asice" | "sce") => Self::Asice,
            _ => Self::Generic,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Xml => "xml",
            Self::Odf => "odf",
            Self::Docx => "docx",
            Self::Ooxml => "ooxml",
            Self::Asice => "asice",
            Self::Generic => "generic",
        }
    }

    pub fn format_label(&self) -> &'static str {
        match self {
            Self::Pdf => "PAdES-B-LTA (PDF nativo)",
            Self::Xml => "XAdES-B-LTA (XML nativo)",
            Self::Odf => "XAdES-B-LTA (ODF nativo)",
            Self::Docx | Self::Ooxml => "XAdES-B-LTA (OOXML nativo)",
            Self::Asice | Self::Generic => "ASiC-E / XAdES-B-LTA (.asice)",
        }
    }

    /// Whether the signed output keeps the original extension (true) or wraps into `.asice` (false).
    pub fn is_native_extension(&self) -> bool {
        !matches!(self, Self::Generic)
    }
}

/// Optional floating visual signature line placement for `.docx` files (zero text reflow).
#[derive(Debug, Clone)]
pub struct DocxVisualSignature {
    /// Horizontal offset from left edge of page in points (`1pt = 1/72 in`).
    pub x_pt: f32,
    /// Vertical offset from top edge of page in points (`1pt = 1/72 in`).
    pub y_pt: f32,
    /// 0-based index of a `<w:p>` on the target page to anchor the floating VML run to.
    pub anchor_paragraph_index: usize,
    /// Signer display name (CN) rendered onto the monochrome stamp PNG and Word `o:suggestedsigner`.
    pub signer_name: String,
    /// Optional reason rendered onto the monochrome stamp PNG and `SignatureComments`.
    pub reason: Option<String>,
    /// Optional pre-rendered high-DPI PNG bytes from the UI canvas (falls back to built-in renderer).
    pub custom_png_bytes: Option<Vec<u8>>,
    /// Optional custom stamp width in points (defaults to 192pt).
    pub width_pt: Option<f32>,
    /// Optional custom stamp height in points (defaults to 58pt).
    pub height_pt: Option<f32>,
}

// ============================================================================
// Native OpenDocument Format (ODF: .odt, .ods, .odp)
// ============================================================================

/// Sign an ODF package (`.odt`, `.ods`, `.odp`) with a native XAdES-B-LTA signature
/// in `META-INF/documentsignatures.xml`. Preserves existing signatures when co-signing.
pub async fn sign_odf(
    odf_bytes: &[u8],
    signer: &dyn CryptoSigner,
    opts: &XadesSignOptions,
) -> Result<Vec<u8>> {
    let entries = read_zip_entries(odf_bytes)?;
    let mut references = Vec::new();

    for (name, data) in &entries {
        if name == ODF_SIG_PATH || name.ends_with('/') {
            continue;
        }
        let digest = Sha256::digest(data).to_vec();
        references.push(XadesReference {
            id: None,
            uri: percent_encode_zip_uri(name),
            ref_type: None,
            transforms: Vec::new(),
            digest_sha256: digest,
            archive_bytes: Some(data.clone()),
        });
    }

    let sig_xml = build_xades_lta_signature(&references, signer, opts).await?;

    let new_doc_sigs = if let Some(existing) = entries.get(ODF_SIG_PATH) {
        let existing_str = String::from_utf8_lossy(existing);
        if let Some(pos) = existing_str.rfind("</document-signatures>") {
            let mut s = String::with_capacity(existing_str.len() + sig_xml.len());
            s.push_str(&existing_str[..pos]);
            s.push_str(&sig_xml);
            s.push_str(&existing_str[pos..]);
            s.into_bytes()
        } else {
            wrap_odf_document_signatures(&sig_xml)
        }
    } else {
        wrap_odf_document_signatures(&sig_xml)
    };

    let mut out_entries = entries;
    out_entries.insert(ODF_SIG_PATH.to_string(), new_doc_sigs);
    write_zip_entries(&out_entries, true)
}

/// Verify all native XAdES signatures in an ODF package (`.odt`, `.ods`, `.odp`).
pub fn verify_odf(
    odf_bytes: &[u8],
    ca_pool: &[(String, Vec<u8>)],
) -> Result<Vec<XadesSignatureInfo>> {
    let entries = read_zip_entries(odf_bytes)?;
    let Some(sig_bytes) = entries.get(ODF_SIG_PATH) else {
        return Ok(Vec::new());
    };
    verify_xades_signatures_in_xml(sig_bytes, ca_pool, &|uri| {
        let decoded = percent_decode_uri(uri);
        entries.get(&decoded).or_else(|| entries.get(uri)).cloned()
    })
}

fn wrap_odf_document_signatures(sig_xml: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <document-signatures xmlns=\"urn:oasis:names:tc:opendocument:xmlns:digitalsignature:1.0\">\
           {sig_xml}\
         </document-signatures>"
    )
    .into_bytes()
}

// ============================================================================
// Native Office Open XML (OOXML: .docx, .xlsx, .pptx) + .docx Visual Stamp
// ============================================================================

/// Sign an OOXML package (`.docx`, `.xlsx`, `.pptx`) with native OOXML XAdES-B-LTA.
///
/// - When `docx_visual` is `None`: performs an invisible native OOXML co-signature
///   (`_xmlsignatures/sigN.xml`), leaving `word/document.xml` and all prior signatures 100% intact.
/// - When `docx_visual` is `Some(...)`: injects a Microsoft Word `<o:signatureline>` into
///   `word/document.xml` at the chosen paragraph index, renders a monochrome PNG stamp into
///   `<SignatureInfoV1>`, and replaces any old `_xmlsignatures/*` cleanly.
pub async fn sign_ooxml(
    ooxml_bytes: &[u8],
    signer: &dyn CryptoSigner,
    base_opts: &XadesSignOptions,
    docx_visual: Option<&DocxVisualSignature>,
) -> Result<Vec<u8>> {
    let mut entries = read_zip_entries(ooxml_bytes)?;
    let b64 = base64::engine::general_purpose::STANDARD;

    // 1. Optional .docx floating visual signature line injection + embedded monochrome PNG media
    let setup_id_and_png: Option<(String, String)> = if let Some(vis) = docx_visual {
        let doc_xml_bytes = entries
            .get("word/document.xml")
            .cloned()
            .ok_or_else(|| {
                FirmaError::Container("El archivo .docx no contiene word/document.xml".into())
            })?;
        let setup_id = format!("{{{}}}", uuid::Uuid::new_v4().to_string().to_uppercase());
        let cr_offset = FixedOffset::west_opt(6 * 3600).unwrap();
        let date_str = Utc::now()
            .with_timezone(&cr_offset)
            .format("%Y-%m-%d %H:%M -06:00")
            .to_string();
        let clean_reason = vis.reason.as_deref().and_then(sanitize_reason);
        let png_bytes = if let Some(ref custom) = vis.custom_png_bytes {
            custom.clone()
        } else {
            render_monochrome_stamp_png(&vis.signer_name, &date_str, clean_reason.as_deref())?
        };

        // Embed PNG as word/media/firma_stamp.png + add relationship in word/_rels/document.xml.rels
        // so BOTH Microsoft Word and our docx-preview display the floating stamp immediately!
        let media_rel_id = "rIdFirmaStampImg";
        entries.insert("word/media/firma_stamp.png".to_string(), png_bytes.clone());
        let doc_rels = entries
            .get("word/_rels/document.xml.rels")
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|| {
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"></Relationships>".to_string()
            });
        let updated_doc_rels = ensure_image_rel_in_doc_rels(&doc_rels, media_rel_id, "media/firma_stamp.png");
        entries.insert("word/_rels/document.xml.rels".to_string(), updated_doc_rels.into_bytes());

        // Ensure png Default content type exists in [Content_Types].xml
        if let Some(ct_bytes) = entries.get("[Content_Types].xml").cloned() {
            let mut ct_s = String::from_utf8_lossy(&ct_bytes).into_owned();
            if !ct_s.contains("Extension=\"png\"") {
                if let Some(pos) = ct_s.rfind("</Types>") {
                    ct_s.insert_str(pos, "<Default Extension=\"png\" ContentType=\"image/png\"/>");
                    entries.insert("[Content_Types].xml".to_string(), ct_s.into_bytes());
                }
            }
        }

        let updated_doc_xml = inject_docx_signature_line(
            &doc_xml_bytes,
            vis.x_pt,
            vis.y_pt,
            vis.width_pt.unwrap_or(192.0).clamp(90.0, 480.0),
            vis.height_pt.unwrap_or(58.0).clamp(26.0, 180.0),
            vis.anchor_paragraph_index,
            &setup_id,
            media_rel_id,
            &vis.signer_name,
        )?;
        entries.insert("word/document.xml".to_string(), updated_doc_xml);

        // Strip previous signatures since word/document.xml was modified (user already confirmed)
        entries.retain(|k, _| !k.starts_with("_xmlsignatures/"));

        Some((setup_id, b64.encode(png_bytes)))
    } else {
        None
    };

    // 2. Determine next available signature number (sig1.xml, sig2.xml, ...)
    let mut sig_num = 1usize;
    while entries.contains_key(&format!("_xmlsignatures/sig{sig_num}.xml")) {
        sig_num += 1;
    }
    let sig_part_name = format!("_xmlsignatures/sig{sig_num}.xml");
    // [MS-OFFCRYPTO] §2.5.2.1: Microsoft Word REQUIRES Id="idPackageSignature" with default XMLDSig namespace!
    let sig_id = "idPackageSignature".to_string();

    // 3. Parse content types from [Content_Types].xml so idPackageObject references have exact ContentType
    let ct_xml = entries
        .get("[Content_Types].xml")
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let (ct_defaults, ct_overrides) = parse_ooxml_content_types(&ct_xml);

    // 4. Build idPackageObject (<Manifest> over all package parts; EVERY *.rels part uses ECMA-376 RelationshipTransform!)
    let mut manifest_refs = String::new();

    for (name, data) in &entries {
        if name == "[Content_Types].xml"
            || name.starts_with("_xmlsignatures/")
            || name.starts_with("docProps/")
            || name.ends_with('/')
        {
            continue;
        }
        let content_type = resolve_part_content_type(name, &ct_defaults, &ct_overrides);
        let uri = format!("/{}?ContentType={}", percent_encode_zip_uri(name), content_type);

        if name.ends_with(".rels") {
            let non_sig_ids = collect_non_signature_rel_ids(data, name == "_rels/.rels");
            if non_sig_ids.is_empty() {
                continue;
            }
            let mut rel_refs_xml = String::new();
            for rid in &non_sig_ids {
                rel_refs_xml.push_str(&format!(
                    "<mdssi:RelationshipReference xmlns:mdssi=\"http://schemas.openxmlformats.org/package/2006/digital-signature\" SourceId=\"{}\"/>",
                    xml_escape(rid)
                ));
            }
            let transform_block = format!(
                "<Transforms>\
                   <Transform Algorithm=\"http://schemas.openxmlformats.org/package/2006/RelationshipTransform\">\
                     {rel_refs_xml}\
                   </Transform>\
                   <Transform Algorithm=\"{ALG_INC_C14N}\"/>\
                 </Transforms>"
            );
            let transformed_rels = apply_ooxml_relationship_transform(data, &transform_block)?;
            let rels_digest_b64 = b64.encode(Sha256::digest(&transformed_rels));
            manifest_refs.push_str(&format!(
                "<Reference URI=\"{}\">\
                   {transform_block}\
                   <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
                   <DigestValue>{rels_digest_b64}</DigestValue>\
                 </Reference>",
                xml_escape(&uri)
            ));
        } else {
            let digest_b64 = b64.encode(Sha256::digest(data));
            manifest_refs.push_str(&format!(
                "<Reference URI=\"{}\">\
                   <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
                   <DigestValue>{digest_b64}</DigestValue>\
                 </Reference>",
                xml_escape(&uri)
            ));
        }
    }

    let mut sig_root_ns = BTreeMap::new();
    sig_root_ns.insert(String::new(), NS_DS.to_string());

    let signing_time = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let pkg_object_xml = format!(
        "<Object Id=\"idPackageObject\">\
           <Manifest>{manifest_refs}</Manifest>\
           <SignatureProperties>\
             <SignatureProperty Id=\"idSignatureTime\" Target=\"#{sig_id}\">\
               <mdssi:SignatureTime xmlns:mdssi=\"http://schemas.openxmlformats.org/package/2006/digital-signature\">\
                 <mdssi:Format>YYYY-MM-DDThh:mm:ssTZD</mdssi:Format>\
                 <mdssi:Value>{signing_time}</mdssi:Value>\
               </mdssi:SignatureTime>\
             </SignatureProperty>\
           </SignatureProperties>\
         </Object>"
    );
    let pkg_obj_c14n = inclusive_c14n_with_context(pkg_object_xml.as_bytes(), false, &sig_root_ns)?;
    let pkg_obj_digest_b64 = b64.encode(Sha256::digest(&pkg_obj_c14n));

    // 5. Build idOfficeObject (<SignatureInfoV1>) + optional Word idValidSigLnImg / idInvalidSigLnImg objects
    let clean_reason = base_opts
        .reason
        .as_deref()
        .and_then(sanitize_reason)
        .unwrap_or_default();
    let (setup_id_xml, sig_image_xml, sig_type, visual_png_b64) =
        if let Some((sid, png_b64)) = setup_id_and_png {
            (
                format!("<SetupID>{}</SetupID>", xml_escape(&sid)),
                format!("<SignatureImage>{png_b64}</SignatureImage>"),
                2,
                Some(png_b64),
            )
        } else {
            (
                "<SetupID>{00000000-0000-0000-0000-000000000000}</SetupID>".to_string(),
                "<SignatureImage/>".to_string(),
                1,
                None,
            )
        };

    let (valid_img_obj_xml, invalid_img_obj_xml, extra_img_refs_xml) =
        if let Some(ref png_b64) = visual_png_b64 {
            let valid_obj = format!("<Object Id=\"idValidSigLnImg\">{png_b64}</Object>");
            let invalid_obj = format!("<Object Id=\"idInvalidSigLnImg\">{png_b64}</Object>");
            let valid_c14n =
                inclusive_c14n_with_context(valid_obj.as_bytes(), false, &sig_root_ns)?;
            let invalid_c14n =
                inclusive_c14n_with_context(invalid_obj.as_bytes(), false, &sig_root_ns)?;
            let valid_dig = b64.encode(Sha256::digest(&valid_c14n));
            let invalid_dig = b64.encode(Sha256::digest(&invalid_c14n));
            let refs = format!(
                "<Reference Type=\"http://www.w3.org/2000/09/xmldsig#Object\" URI=\"#idValidSigLnImg\">\
                   <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
                   <DigestValue>{valid_dig}</DigestValue>\
                 </Reference>\
                 <Reference Type=\"http://www.w3.org/2000/09/xmldsig#Object\" URI=\"#idInvalidSigLnImg\">\
                   <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
                   <DigestValue>{invalid_dig}</DigestValue>\
                 </Reference>"
            );
            (valid_obj, invalid_obj, refs)
        } else {
            (String::new(), String::new(), String::new())
        };

    let office_object_xml = format!(
        "<Object Id=\"idOfficeObject\">\
           <SignatureProperties>\
             <SignatureProperty Id=\"idOfficeV1Details\" Target=\"#{sig_id}\">\
               <SignatureInfoV1 xmlns=\"http://schemas.microsoft.com/office/2006/digsig\">\
                 {setup_id_xml}\
                 <SignatureText></SignatureText>\
                 {sig_image_xml}\
                 <SignatureComments>{}</SignatureComments>\
                 <WindowsVersion>10.0</WindowsVersion>\
                 <OfficeVersion>16.0</OfficeVersion>\
                 <ApplicationVersion>16.0</ApplicationVersion>\
                 <Monitors>1</Monitors>\
                 <HorizontalResolution>1920</HorizontalResolution>\
                 <VerticalResolution>1080</VerticalResolution>\
                 <ColorDepth>32</ColorDepth>\
                 <SignatureProviderId>{{00000000-0000-0000-0000-000000000000}}</SignatureProviderId>\
                 <SignatureProviderUrl></SignatureProviderUrl>\
                 <SignatureProviderDetails>9</SignatureProviderDetails>\
                 <SignatureType>{sig_type}</SignatureType>\
               </SignatureInfoV1>\
             </SignatureProperty>\
           </SignatureProperties>\
         </Object>",
        xml_escape(&clean_reason)
    );
    let office_obj_c14n =
        inclusive_c14n_with_context(office_object_xml.as_bytes(), false, &sig_root_ns)?;
    let office_obj_digest_b64 = b64.encode(Sha256::digest(&office_obj_c14n));

    // 6. Build [MS-OFFCRYPTO] compliant XAdES-X-L / B-LTA <Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="idPackageSignature">
    let signer_cert_der = signer.certificate_der();
    let signer_cert = Certificate::from_der(signer_cert_der)
        .map_err(|e| FirmaError::Certificate(format!("Invalid signer X.509 certificate: {e}")))?;
    let cert_digest_b64 = b64.encode(Sha256::digest(signer_cert_der));
    let issuer_name_str = signer_cert.tbs_certificate.issuer.to_string();
    let serial_decimal = serial_bytes_to_decimal(signer_cert.tbs_certificate.serial_number.as_bytes());

    let signed_props_xml = format!(
        "<xd:SignedProperties Id=\"idSignedProperties\">\
           <xd:SignedSignatureProperties>\
             <xd:SigningTime>{signing_time}</xd:SigningTime>\
             <xd:SigningCertificate>\
               <xd:Cert>\
                 <xd:CertDigest>\
                   <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
                   <DigestValue>{cert_digest_b64}</DigestValue>\
                 </xd:CertDigest>\
                 <xd:IssuerSerial>\
                   <X509IssuerName>{}</X509IssuerName>\
                   <X509SerialNumber>{serial_decimal}</X509SerialNumber>\
                 </xd:IssuerSerial>\
               </xd:Cert>\
             </xd:SigningCertificate>\
             <xd:SignaturePolicyIdentifier><xd:SignaturePolicyImplied/></xd:SignaturePolicyIdentifier>\
           </xd:SignedSignatureProperties>\
         </xd:SignedProperties>",
        xml_escape(&issuer_name_str)
    );
    let mut qp_ns = sig_root_ns.clone();
    qp_ns.insert("xd".to_string(), NS_XADES.to_string());
    let signed_props_c14n =
        inclusive_c14n_with_context(signed_props_xml.as_bytes(), false, &qp_ns)?;
    let signed_props_digest_b64 = b64.encode(Sha256::digest(&signed_props_c14n));

    let signed_info_xml = format!(
        "<SignedInfo>\
           <CanonicalizationMethod Algorithm=\"{ALG_INC_C14N}\"/>\
           <SignatureMethod Algorithm=\"{ALG_RSA_SHA256}\"/>\
           <Reference Type=\"http://www.w3.org/2000/09/xmldsig#Object\" URI=\"#idPackageObject\">\
             <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
             <DigestValue>{pkg_obj_digest_b64}</DigestValue>\
           </Reference>\
           <Reference Type=\"http://www.w3.org/2000/09/xmldsig#Object\" URI=\"#idOfficeObject\">\
             <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
             <DigestValue>{office_obj_digest_b64}</DigestValue>\
           </Reference>\
           <Reference Type=\"{TYPE_SIGNED_PROPERTIES}\" URI=\"#idSignedProperties\">\
             <Transforms>\
               <Transform Algorithm=\"{ALG_INC_C14N}\"/>\
             </Transforms>\
             <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
             <DigestValue>{signed_props_digest_b64}</DigestValue>\
           </Reference>\
           {extra_img_refs_xml}\
         </SignedInfo>"
    );
    let signed_info_c14n =
        inclusive_c14n_with_context(signed_info_xml.as_bytes(), false, &sig_root_ns)?;
    let sig_bytes = signer
        .sign_hash(&Sha256::digest(&signed_info_c14n))
        .map_err(|e| FirmaError::Pkcs11(format!("Smart card signing failed: {e}")))?;
    let sig_val_b64 = b64.encode(&sig_bytes);
    let sig_value_xml = format!("<SignatureValue>{sig_val_b64}</SignatureValue>");
    let sig_value_c14n =
        inclusive_c14n_with_context(sig_value_xml.as_bytes(), false, &sig_root_ns)?;

    // [MS-OFFCRYPTO] + Firmador Libre: <KeyInfo><X509Data> MUST contain ONLY the leaf signer cert
    // (intermediate & root CAs go in <xd:CertificateValues>)!
    let key_info_xml = format!(
        "<KeyInfo><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo>",
        b64.encode(signer_cert_der)
    );

    let unsigned_props_xml = if base_opts.enable_lta {
        let tsa = TsaClient::new(&base_opts.tsa_url);
        let sig_tst_der = tsa
            .timestamp(&Sha256::digest(&sig_value_c14n))
            .await
            .map_err(|e| FirmaError::Tsa(format!("BCCR TSA SignatureTimeStamp failed: {e}")))?;
        let sig_tst_b64 = b64.encode(&sig_tst_der);

        let signer_chain_certs: Vec<Certificate> = signer
            .certificate_chain_der()
            .into_iter()
            .filter_map(|der| Certificate::from_der(der).ok())
            .collect();
        let tsa_chain_certs =
            crate::pdf::extract_tsa_chain_certs(&sig_tst_der, &base_opts.ca_pool);

        // Collect Signer LTV and TSA LTV SEPARATELY so GAUDI's <TimeStampValidationData> gets the exact TSA certs & CRLs!
        let mut signer_dss = DssBuilder::new();
        let mut tsa_dss = DssBuilder::new();
        let ocsp_client = OcspClient::new();
        let crl_client = CrlClient::new();
        if !signer_chain_certs.is_empty() {
            let _ = signer_dss
                .collect_validation_data(&signer_chain_certs, &ocsp_client, &crl_client)
                .await;
        }
        if !tsa_chain_certs.is_empty() {
            let _ = tsa_dss
                .collect_validation_data(&tsa_chain_certs, &ocsp_client, &crl_client)
                .await;
        }

        // 1. Signer <xd:CertificateValues> & <xd:CompleteCertificateRefs>
        let mut signer_cert_ders: Vec<Vec<u8>> = Vec::new();
        let mut seen_signer = std::collections::HashSet::new();
        seen_signer.insert(signer_cert_der.to_vec());
        for c_der in signer.certificate_chain_der().into_iter().skip(1) {
            if seen_signer.insert(c_der.to_vec()) {
                signer_cert_ders.push(c_der.to_vec());
            }
        }
        for c_der in &signer_dss.certificates {
            if seen_signer.insert(c_der.clone()) {
                signer_cert_ders.push(c_der.clone());
            }
        }

        let mut cert_vals = String::new();
        let mut cert_refs = String::new();
        for c_der in &signer_cert_ders {
            cert_vals.push_str(&format!(
                "<xd:EncapsulatedX509Certificate>{}</xd:EncapsulatedX509Certificate>",
                b64.encode(c_der)
            ));
            if let Ok(c) = Certificate::from_der(c_der) {
                let dig = b64.encode(Sha256::digest(c_der));
                let iss = c.tbs_certificate.issuer.to_string();
                let ser = serial_bytes_to_decimal(c.tbs_certificate.serial_number.as_bytes());
                cert_refs.push_str(&format!(
                    "<xd:Cert>\
                       <xd:CertDigest>\
                         <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
                         <DigestValue>{dig}</DigestValue>\
                       </xd:CertDigest>\
                       <xd:IssuerSerial>\
                         <X509IssuerName>{}</X509IssuerName>\
                         <X509SerialNumber>{ser}</X509SerialNumber>\
                       </xd:IssuerSerial>\
                     </xd:Cert>",
                    xml_escape(&iss)
                ));
            }
        }
        let cert_vals_xml = if cert_vals.is_empty() {
            String::new()
        } else {
            format!("<xd:CertificateValues>{cert_vals}</xd:CertificateValues>")
        };
        let complete_cert_refs_xml = if cert_refs.is_empty() {
            String::new()
        } else {
            format!("<xd:CompleteCertificateRefs><xd:CertRefs>{cert_refs}</xd:CertRefs></xd:CompleteCertificateRefs>")
        };

        // 2. <TimeStampValidationData xmlns="http://uri.etsi.org/01903/v1.4.1#"> (TSA chain certs + TSA CRLs/OCSP!)
        let mut tsa_cert_vals = String::new();
        let mut seen_tsa = std::collections::HashSet::new();
        for c in &tsa_chain_certs {
            if let Ok(c_der) = c.to_der() {
                if seen_tsa.insert(c_der.clone()) {
                    tsa_cert_vals.push_str(&format!(
                        "<xd:EncapsulatedX509Certificate>{}</xd:EncapsulatedX509Certificate>",
                        b64.encode(&c_der)
                    ));
                }
            }
        }
        for c_der in &tsa_dss.certificates {
            if seen_tsa.insert(c_der.clone()) {
                tsa_cert_vals.push_str(&format!(
                    "<xd:EncapsulatedX509Certificate>{}</xd:EncapsulatedX509Certificate>",
                    b64.encode(c_der)
                ));
            }
        }
        let mut tsa_rev_vals = String::new();
        if !tsa_dss.crls.is_empty() {
            tsa_rev_vals.push_str("<xd:CRLValues>");
            for crl in &tsa_dss.crls {
                tsa_rev_vals.push_str(&format!(
                    "<xd:EncapsulatedCRLValue>{}</xd:EncapsulatedCRLValue>",
                    b64.encode(crl)
                ));
            }
            tsa_rev_vals.push_str("</xd:CRLValues>");
        }
        if !tsa_dss.ocsp_responses.is_empty() {
            tsa_rev_vals.push_str("<xd:OCSPValues>");
            for ocsp in &tsa_dss.ocsp_responses {
                tsa_rev_vals.push_str(&format!(
                    "<xd:EncapsulatedOCSPValue>{}</xd:EncapsulatedOCSPValue>",
                    b64.encode(ocsp)
                ));
            }
            tsa_rev_vals.push_str("</xd:OCSPValues>");
        }
        let ts_val_data_xml = if tsa_cert_vals.is_empty() && tsa_rev_vals.is_empty() {
            String::new()
        } else {
            let tc = if tsa_cert_vals.is_empty() {
                String::new()
            } else {
                format!("<xd:CertificateValues>{tsa_cert_vals}</xd:CertificateValues>")
            };
            let tr = if tsa_rev_vals.is_empty() {
                String::new()
            } else {
                format!("<xd:RevocationValues>{tsa_rev_vals}</xd:RevocationValues>")
            };
            format!("<TimeStampValidationData xmlns=\"http://uri.etsi.org/01903/v1.4.1#\">{tc}{tr}</TimeStampValidationData>")
        };

        // 3. Signer <xd:CompleteRevocationRefs> & <xd:RevocationValues>
        let mut rev_vals = String::new();
        let mut crl_refs = String::new();
        if !signer_dss.crls.is_empty() {
            rev_vals.push_str("<xd:CRLValues>");
            for crl in &signer_dss.crls {
                rev_vals.push_str(&format!(
                    "<xd:EncapsulatedCRLValue>{}</xd:EncapsulatedCRLValue>",
                    b64.encode(crl)
                ));
                let crl_dig = b64.encode(Sha256::digest(crl));
                crl_refs.push_str(&format!(
                    "<xd:CRLRef>\
                       <xd:DigestAlgAndValue>\
                         <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
                         <DigestValue>{crl_dig}</DigestValue>\
                       </xd:DigestAlgAndValue>\
                     </xd:CRLRef>"
                ));
            }
            rev_vals.push_str("</xd:CRLValues>");
        }
        let mut ocsp_refs = String::new();
        if !signer_dss.ocsp_responses.is_empty() {
            rev_vals.push_str("<xd:OCSPValues>");
            for ocsp in &signer_dss.ocsp_responses {
                rev_vals.push_str(&format!(
                    "<xd:EncapsulatedOCSPValue>{}</xd:EncapsulatedOCSPValue>",
                    b64.encode(ocsp)
                ));
                let ocsp_dig = b64.encode(Sha256::digest(ocsp));
                ocsp_refs.push_str(&format!(
                    "<xd:OCSPRef>\
                       <xd:OCSPIdentifier><xd:ProducedAt>{signing_time}</xd:ProducedAt></xd:OCSPIdentifier>\
                       <xd:DigestAlgAndValue>\
                         <DigestMethod Algorithm=\"{ALG_SHA256}\"/>\
                         <DigestValue>{ocsp_dig}</DigestValue>\
                       </xd:DigestAlgAndValue>\
                     </xd:OCSPRef>"
                ));
            }
            rev_vals.push_str("</xd:OCSPValues>");
        }
        let mut rev_refs_inner = String::new();
        if !crl_refs.is_empty() {
            rev_refs_inner.push_str(&format!("<xd:CRLRefs>{crl_refs}</xd:CRLRefs>"));
        }
        if !ocsp_refs.is_empty() {
            rev_refs_inner.push_str(&format!("<xd:OCSPRefs>{ocsp_refs}</xd:OCSPRefs>"));
        }
        let complete_rev_refs_xml = if rev_refs_inner.is_empty() {
            String::new()
        } else {
            format!("<xd:CompleteRevocationRefs>{rev_refs_inner}</xd:CompleteRevocationRefs>")
        };
        let rev_vals_xml = if rev_vals.is_empty() {
            String::new()
        } else {
            format!("<xd:RevocationValues>{rev_vals}</xd:RevocationValues>")
        };

        // 4. <xd:SignatureTimeStamp> + <xd:SigAndRefsTimeStamp> (exact GAUDI + Word XAdES-X-L order!)
        let sig_ts_xml = format!(
            "<xd:SignatureTimeStamp>\
               <CanonicalizationMethod Algorithm=\"{ALG_INC_C14N}\"/>\
               <xd:EncapsulatedTimeStamp>{sig_tst_b64}</xd:EncapsulatedTimeStamp>\
             </xd:SignatureTimeStamp>"
        );
        let mut sig_and_refs_hasher = Sha256::new();
        sig_and_refs_hasher.update(&sig_value_c14n);
        sig_and_refs_hasher.update(inclusive_c14n_with_context(sig_ts_xml.as_bytes(), false, &qp_ns)?);
        if !complete_cert_refs_xml.is_empty() {
            sig_and_refs_hasher.update(inclusive_c14n_with_context(
                complete_cert_refs_xml.as_bytes(),
                false,
                &qp_ns,
            )?);
        }
        if !complete_rev_refs_xml.is_empty() {
            sig_and_refs_hasher.update(inclusive_c14n_with_context(
                complete_rev_refs_xml.as_bytes(),
                false,
                &qp_ns,
            )?);
        }
        let refs_tst_der = tsa
            .timestamp(&sig_and_refs_hasher.finalize())
            .await
            .map_err(|e| FirmaError::Tsa(format!("BCCR TSA SigAndRefsTimeStamp failed: {e}")))?;
        let refs_tst_b64 = b64.encode(&refs_tst_der);

        format!(
            "<xd:UnsignedProperties>\
               <xd:UnsignedSignatureProperties>\
                 {cert_vals_xml}\
                 {sig_ts_xml}\
                 {ts_val_data_xml}\
                 {complete_cert_refs_xml}\
                 {complete_rev_refs_xml}\
                 {rev_vals_xml}\
                 <xd:SigAndRefsTimeStamp>\
                   <CanonicalizationMethod Algorithm=\"{ALG_INC_C14N}\"/>\
                   <xd:EncapsulatedTimeStamp>{refs_tst_b64}</xd:EncapsulatedTimeStamp>\
                 </xd:SigAndRefsTimeStamp>\
               </xd:UnsignedSignatureProperties>\
             </xd:UnsignedProperties>"
        )
    } else {
        String::new()
    };

    let sig_xml = format!(
        "<Signature xmlns=\"{NS_DS}\" Id=\"{sig_id}\">\
           {signed_info_xml}\
           {sig_value_xml}\
           {key_info_xml}\
           {pkg_object_xml}\
           {office_object_xml}\
           <Object>\
             <xd:QualifyingProperties xmlns:xd=\"{NS_XADES}\" Target=\"#{sig_id}\">\
               {signed_props_xml}\
               {unsigned_props_xml}\
             </xd:QualifyingProperties>\
           </Object>\
           {valid_img_obj_xml}\
           {invalid_img_obj_xml}\
         </Signature>"
    );
    let sig_file_bytes = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{sig_xml}").into_bytes();

    // 7. Write _xmlsignatures/sigN.xml, origin.sigs, origin.sigs.rels, [Content_Types].xml, _rels/.rels
    entries.insert(sig_part_name.clone(), sig_file_bytes);
    entries
        .entry("_xmlsignatures/origin.sigs".to_string())
        .or_insert_with(Vec::new);

    let origin_rels = update_origin_sigs_rels(
        entries.get("_xmlsignatures/_rels/origin.sigs.rels").map(|v| v.as_slice()),
        &format!("sig{sig_num}.xml"),
        sig_num,
    );
    entries.insert("_xmlsignatures/_rels/origin.sigs.rels".to_string(), origin_rels);

    let updated_ct = update_ooxml_content_types(&ct_xml, &format!("/{sig_part_name}"));
    entries.insert("[Content_Types].xml".to_string(), updated_ct.into_bytes());

    let root_rels = entries
        .get("_rels/.rels")
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| {
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"></Relationships>".to_string()
        });
    let updated_root_rels = ensure_origin_rel_in_root_rels(&root_rels);
    entries.insert("_rels/.rels".to_string(), updated_root_rels.into_bytes());

    write_zip_entries(&entries, false)
}

/// Verify all native OOXML signatures in `_xmlsignatures/sig*.xml`.
pub fn verify_ooxml(
    ooxml_bytes: &[u8],
    ca_pool: &[(String, Vec<u8>)],
) -> Result<Vec<XadesSignatureInfo>> {
    let entries = read_zip_entries(ooxml_bytes)?;
    let mut results = Vec::new();

    for (name, data) in &entries {
        if name.starts_with("_xmlsignatures/") && name.ends_with(".xml") {
            let mut sigs = verify_xades_signatures_in_xml(data, ca_pool, &|uri| {
                // Strip leading '/' and '?ContentType=...'
                let path_only = uri.split('?').next().unwrap_or(uri).trim_start_matches('/');
                let decoded = percent_decode_uri(path_only);
                entries.get(&decoded).or_else(|| entries.get(path_only)).cloned()
            })?;

            // Also verify every <Reference> inside <Manifest> (idPackageObject) matches actual ZIP parts!
            let xml_str = String::from_utf8_lossy(data);
            let manifest_ok = verify_ooxml_manifest_digests(&xml_str, &entries);
            for s in &mut sigs {
                if !manifest_ok {
                    s.integrity_ok = false;
                    s.is_valid_overall = false;
                }
            }
            results.extend(sigs);
        }
    }

    Ok(results)
}

fn verify_ooxml_manifest_digests(sig_xml: &str, entries: &BTreeMap<String, Vec<u8>>) -> bool {
    let b64 = base64::engine::general_purpose::STANDARD;
    let manifests = crate::xades::extract_elements_by_local_name(sig_xml, "Manifest");
    for m in manifests {
        let refs = crate::xades::extract_elements_by_local_name(&m, "Reference");
        for r in refs {
            let Some(uri_start) = r.find("URI=\"") else {
                continue;
            };
            let rest = &r[uri_start + 5..];
            let Some(uri_end) = rest.find('"') else {
                continue;
            };
            let uri = &rest[..uri_end];
            let path_only = uri.split('?').next().unwrap_or(uri).trim_start_matches('/');
            let decoded = percent_decode_uri(path_only);

            let Some(expected) = crate::xades::extract_element_texts(&r, "DigestValue")
                .into_iter()
                .next()
            else {
                return false;
            };
            let expected_clean: String = expected.chars().filter(|c| !c.is_whitespace()).collect();
            let Some(part_bytes) = entries.get(&decoded).or_else(|| entries.get(path_only)) else {
                return false;
            };

            let digest_alg = crate::xades::extract_elements_by_local_name(&r, "DigestMethod")
                .into_iter()
                .next()
                .and_then(|el| extract_xml_attr(&el, "Algorithm"))
                .unwrap_or_else(|| ALG_SHA256.to_string());

            // Handle ECMA-376 OOXML RelationshipTransform (used by Microsoft Word / GAUDI on *.rels parts)
            if r.contains("RelationshipTransform") {
                if let Ok(transformed) = apply_ooxml_relationship_transform(part_bytes, &r) {
                    let actual =
                        b64.encode(crate::xades::compute_digest_by_alg(&digest_alg, &transformed));
                    if actual == expected_clean {
                        continue;
                    }
                }
                return false;
            }

            let actual = b64.encode(crate::xades::compute_digest_by_alg(&digest_alg, part_bytes));
            if actual != expected_clean {
                return false;
            }
        }
    }
    true
}

/// Apply ECMA-376 Part 2 §13.2.4.24 OOXML RelationshipTransform:
/// filter `<Relationship>` elements by `SourceId` (or `SourceType`), ensure `TargetMode="Internal"`,
/// sort by `Id` ascending, and canonicalize via Inclusive C14N.
fn apply_ooxml_relationship_transform(rels_bytes: &[u8], ref_xml: &str) -> Result<Vec<u8>> {
    use std::collections::BTreeSet;

    let mut source_ids: BTreeSet<String> = BTreeSet::new();
    let mut source_types: BTreeSet<String> = BTreeSet::new();

    for el in crate::xades::extract_elements_by_local_name(ref_xml, "RelationshipReference") {
        if let Some(s) = extract_xml_attr(&el, "SourceId") {
            source_ids.insert(s);
        }
    }
    for el in crate::xades::extract_elements_by_local_name(ref_xml, "RelationshipsGroupReference") {
        if let Some(t) = extract_xml_attr(&el, "SourceType") {
            source_types.insert(t);
        }
    }

    let rels_str = String::from_utf8_lossy(rels_bytes);
    let mut kept: Vec<(String, String, String, String)> = Vec::new();
    let mut reader = quick_xml::Reader::from_str(&rels_str);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(quick_xml::events::Event::Eof) | Err(_) => break,
            Ok(quick_xml::events::Event::Empty(e)) | Ok(quick_xml::events::Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "Relationship" || name.ends_with(":Relationship") {
                    let mut id = String::new();
                    let mut rtype = String::new();
                    let mut target = String::new();
                    let mut target_mode = String::from("Internal");
                    for a in e.attributes().flatten() {
                        let k = String::from_utf8_lossy(a.key.as_ref());
                        let v = a.unescape_value().ok().map(|s| s.into_owned()).unwrap_or_default();
                        match k.as_ref() {
                            "Id" => id = v,
                            "Type" => rtype = v,
                            "Target" => target = v,
                            "TargetMode" => target_mode = v,
                            _ => {}
                        }
                    }
                    let include = (source_ids.is_empty() && source_types.is_empty())
                        || source_ids.contains(&id)
                        || source_types.contains(&rtype);
                    if include {
                        kept.push((id, target, target_mode, rtype));
                    }
                }
            }
            _ => {}
        }
    }

    kept.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::from(
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for (id, target, target_mode, rtype) in kept {
        out.push_str(&format!(
            "<Relationship Id=\"{}\" Target=\"{}\" TargetMode=\"{}\" Type=\"{}\"></Relationship>",
            xml_escape(&id),
            xml_escape(&target),
            xml_escape(&target_mode),
            xml_escape(&rtype),
        ));
    }
    out.push_str("</Relationships>");
    Ok(out.into_bytes())
}

fn collect_non_signature_rel_ids(rels_bytes: &[u8], is_root_rels: bool) -> Vec<String> {
    let rels_str = String::from_utf8_lossy(rels_bytes);
    let mut ids = Vec::new();
    let mut reader = quick_xml::Reader::from_str(&rels_str);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(quick_xml::events::Event::Eof) | Err(_) => break,
            Ok(quick_xml::events::Event::Empty(e)) | Ok(quick_xml::events::Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "Relationship" || name.ends_with(":Relationship") {
                    let mut id = None;
                    let mut rtype = None;
                    let mut target = None;
                    for a in e.attributes().flatten() {
                        let k = String::from_utf8_lossy(a.key.as_ref());
                        let v = a.unescape_value().ok().map(|s| s.into_owned());
                        match k.as_ref() {
                            "Id" => id = v,
                            "Type" => rtype = v,
                            "Target" => target = v,
                            _ => {}
                        }
                    }
                    if let (Some(id), Some(rtype)) = (id, rtype) {
                        let is_doc_prop = is_root_rels
                            && target
                                .as_deref()
                                .is_some_and(|t| t.starts_with("docProps/"));
                        if rtype != OOXML_REL_ORIGIN && rtype != OOXML_REL_SIG && !is_doc_prop {
                            ids.push(id);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    ids
}

fn extract_xml_attr(xml: &str, attr_name: &str) -> Option<String> {
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(quick_xml::events::Event::Start(e)) | Ok(quick_xml::events::Event::Empty(e)) => {
                for a in e.attributes().flatten() {
                    if String::from_utf8_lossy(a.key.as_ref()) == attr_name {
                        return a.unescape_value().ok().map(|v| v.into_owned());
                    }
                }
                return None;
            }
            Ok(quick_xml::events::Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

/// Inject a floating Microsoft Word `<o:signatureline>` VML run into `word/document.xml`
/// anchored inside the `anchor_paragraph_index`-th `<w:p>` so NO text is ever pushed or reflowed.
fn inject_docx_signature_line(
    doc_xml_bytes: &[u8],
    x_pt: f32,
    y_pt: f32,
    width_pt: f32,
    height_pt: f32,
    anchor_paragraph_index: usize,
    setup_id: &str,
    media_rel_id: &str,
    signer_name: &str,
) -> Result<Vec<u8>> {
    let mut xml = String::from_utf8(doc_xml_bytes.to_vec())
        .map_err(|_| FirmaError::Container("word/document.xml no es UTF-8 válido".into()))?;

    // Ensure v:, o:, and r: namespaces exist on <w:document ...>
    if let Some(doc_start) = xml.find("<w:document") {
        if let Some(rel_end) = xml[doc_start..].find('>') {
            let tag_end = doc_start + rel_end;
            let header_tag = &xml[doc_start..tag_end];
            let mut extra_ns = String::new();
            if !header_tag.contains("xmlns:v=") {
                extra_ns.push_str(" xmlns:v=\"urn:schemas-microsoft-com:vml\"");
            }
            if !header_tag.contains("xmlns:o=") {
                extra_ns.push_str(" xmlns:o=\"urn:schemas-microsoft-com:office:office\"");
            }
            if !header_tag.contains("xmlns:r=") {
                extra_ns.push_str(" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"");
            }
            if !extra_ns.is_empty() {
                xml.insert_str(tag_end, &extra_ns);
            }
        }
    }

    let x_clamped = x_pt.max(0.0);
    let y_clamped = y_pt.max(0.0);
    let shapetype_xml = if xml.contains("id=\"_x0000_t75\"") {
        ""
    } else {
        "<v:shapetype id=\"_x0000_t75\" coordsize=\"21600,21600\" o:spt=\"75\" o:preferrelative=\"t\" path=\"m@4@5l@4@11@9@11@9@5xe\" filled=\"f\" stroked=\"f\"><v:stroke joinstyle=\"miter\"/><v:path o:extrusionok=\"f\" gradientshapeok=\"t\" o:connecttype=\"rect\"/><o:lock v:ext=\"edit\" aspectratio=\"t\"/></v:shapetype>"
    };
    let floating_run = format!(
        "<w:r><w:pict>{shapetype_xml}\
           <v:shape id=\"_x0000_s1026\" type=\"#_x0000_t75\" \
             style=\"position:absolute;margin-left:{x_clamped:.1}pt;margin-top:{y_clamped:.1}pt;width:{width_pt:.1}pt;height:{height_pt:.1}pt;z-index:251659264;visibility:visible;mso-wrap-style:square;mso-position-horizontal:absolute;mso-position-horizontal-relative:page;mso-position-vertical:absolute;mso-position-vertical-relative:page\" \
             o:spt=\"75\" stroked=\"f\" filled=\"f\" o:allowincell=\"f\">\
             <v:imagedata r:id=\"{}\" o:title=\"\"/>\
             <o:signatureline v:ext=\"edit\" id=\"{}\" issignatureline=\"t\" showsigndate=\"t\" \
               provid=\"{{00000000-0000-0000-0000-000000000000}}\" o:suggestedsigner=\"{}\"/>\
           </v:shape>\
         </w:pict></w:r>",
        xml_escape(media_rel_id),
        xml_escape(setup_id),
        xml_escape(signer_name)
    );

    // Locate all </w:p> closing tags inside <w:body> and inject the floating run right before </w:p>
    let body_open_end = xml
        .find("<w:body")
        .and_then(|s| xml[s..].find('>').map(|r| s + r + 1))
        .ok_or_else(|| FirmaError::Container("No se encontró <w:body> en word/document.xml".into()))?;
    let body_close = xml
        .rfind("</w:body>")
        .ok_or_else(|| FirmaError::Container("No se encontró </w:body> en word/document.xml".into()))?;

    let mut p_close_positions: Vec<usize> = Vec::new();
    let mut search_from = body_open_end;
    while let Some(rel) = xml[search_from..body_close].find("</w:p>") {
        let abs = search_from + rel;
        p_close_positions.push(abs);
        search_from = abs + 6;
    }

    if let Some(&target_pos) = p_close_positions
        .get(anchor_paragraph_index)
        .or_else(|| p_close_positions.last())
    {
        xml.insert_str(target_pos, &floating_run);
    } else {
        // Fallback if document body has zero paragraphs
        let wrapped = format!("<w:p>{floating_run}</w:p>");
        xml.insert_str(body_open_end, &wrapped);
    }

    Ok(xml.into_bytes())
}

fn parse_ooxml_content_types(ct_xml: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut defaults = BTreeMap::new();
    let mut overrides = BTreeMap::new();
    let mut reader = quick_xml::Reader::from_str(ct_xml);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(quick_xml::events::Event::Eof) | Err(_) => break,
            Ok(quick_xml::events::Event::Empty(e)) | Ok(quick_xml::events::Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let mut ext = None;
                let mut part = None;
                let mut ct = None;
                for a in e.attributes().flatten() {
                    let k = String::from_utf8_lossy(a.key.as_ref());
                    let v = a.unescape_value().ok().map(|s| s.into_owned());
                    match k.as_ref() {
                        "Extension" => ext = v,
                        "PartName" => part = v,
                        "ContentType" => ct = v,
                        _ => {}
                    }
                }
                if name.ends_with("Default") {
                    if let (Some(e), Some(c)) = (ext, ct) {
                        defaults.insert(e.to_ascii_lowercase(), c);
                    }
                } else if name.ends_with("Override") {
                    if let (Some(p), Some(c)) = (part, ct) {
                        overrides.insert(p.trim_start_matches('/').to_string(), c);
                    }
                }
            }
            _ => {}
        }
    }
    (defaults, overrides)
}

fn resolve_part_content_type(
    part_name: &str,
    defaults: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> String {
    if let Some(ct) = overrides.get(part_name) {
        return ct.clone();
    }
    if let Some(ext) = Path::new(part_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
    {
        if let Some(ct) = defaults.get(&ext) {
            return ct.clone();
        }
    }
    if part_name.ends_with(".rels") {
        return OOXML_CT_RELS.to_string();
    }
    "application/xml".to_string()
}

fn update_origin_sigs_rels(existing: Option<&[u8]>, target_sig: &str, sig_num: usize) -> Vec<u8> {
    let rel_entry = format!(
        "<Relationship Id=\"rIdSig{sig_num}\" Type=\"{OOXML_REL_SIG}\" Target=\"{target_sig}\"/>"
    );
    if let Some(bytes) = existing {
        let s = String::from_utf8_lossy(bytes);
        if let Some(pos) = s.rfind("</Relationships>") {
            let mut out = String::with_capacity(s.len() + rel_entry.len());
            out.push_str(&s[..pos]);
            out.push_str(&rel_entry);
            out.push_str(&s[pos..]);
            return out.into_bytes();
        }
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
           {rel_entry}\
         </Relationships>"
    )
    .into_bytes()
}

fn update_ooxml_content_types(ct_xml: &str, sig_part_with_slash: &str) -> String {
    let mut s = ct_xml.to_string();
    let mut to_add = String::new();
    if !s.contains("Extension=\"sigs\"") {
        to_add.push_str(&format!(
            "<Default Extension=\"sigs\" ContentType=\"{OOXML_CT_ORIGIN}\"/>"
        ));
    }
    if !s.contains(&format!("PartName=\"{sig_part_with_slash}\"")) {
        to_add.push_str(&format!(
            "<Override PartName=\"{sig_part_with_slash}\" ContentType=\"{OOXML_CT_XMLSIG}\"/>"
        ));
    }
    if let Some(pos) = s.rfind("</Types>") {
        s.insert_str(pos, &to_add);
    }
    s
}

fn ensure_image_rel_in_doc_rels(doc_rels: &str, rel_id: &str, target: &str) -> String {
    if doc_rels.contains(&format!("Id=\"{rel_id}\"")) {
        return doc_rels.to_string();
    }
    let rel = format!(
        "<Relationship Id=\"{rel_id}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"{target}\"/>"
    );
    let mut s = doc_rels.to_string();
    if let Some(pos) = s.rfind("</Relationships>") {
        s.insert_str(pos, &rel);
    }
    s
}

/// Convert big-endian unsigned certificate serial number bytes to decimal string (for `<X509SerialNumber>`).
fn serial_bytes_to_decimal(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0];
    for &b in bytes {
        let mut carry = b as u32;
        for d in &mut digits {
            let val = (*d as u32) * 256 + carry;
            *d = (val % 10) as u8;
            carry = val / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && *digits.last().unwrap() == 0 {
        digits.pop();
    }
    digits.into_iter().rev().map(|d| (b'0' + d) as char).collect()
}

fn ensure_origin_rel_in_root_rels(root_rels: &str) -> String {
    if root_rels.contains(OOXML_REL_ORIGIN) {
        return root_rels.to_string();
    }
    let rel = format!(
        "<Relationship Id=\"rIdFirmaDigitalOrigin\" Type=\"{OOXML_REL_ORIGIN}\" Target=\"_xmlsignatures/origin.sigs\"/>"
    );
    let mut s = root_rels.to_string();
    if let Some(pos) = s.rfind("</Relationships>") {
        s.insert_str(pos, &rel);
    }
    s
}

// ============================================================================
// Official ETSI ASiC-E Container (.asice — .doc, images, and any other file)
// ============================================================================

/// Sign any arbitrary file (`.doc`, `.xls`, `.ppt`, `.jpg`, `.png`, `.txt`, etc.) into an official
/// Costa Rica **ASiC-E (`.asice`)** container, or co-sign an existing `.asice` container cleanly!
pub async fn sign_asice(
    input_bytes: &[u8],
    original_file_name: &str,
    already_asice: bool,
    signer: &dyn CryptoSigner,
    opts: &XadesSignOptions,
) -> Result<Vec<u8>> {
    let mut entries: BTreeMap<String, Vec<u8>> = if already_asice {
        read_zip_entries(input_bytes)?
    } else {
        let mut map = BTreeMap::new();
        map.insert("mimetype".to_string(), ASICE_MIMETYPE.as_bytes().to_vec());
        map.insert(original_file_name.to_string(), input_bytes.to_vec());
        map.insert(
            "META-INF/manifest.xml".to_string(),
            build_asice_manifest(original_file_name).into_bytes(),
        );
        map
    };

    // Hash every payload file (excluding mimetype and META-INF/*)
    let mut references = Vec::new();
    for (name, data) in &entries {
        if name == "mimetype" || name.starts_with("META-INF/") || name.ends_with('/') {
            continue;
        }
        let digest = Sha256::digest(data).to_vec();
        references.push(XadesReference {
            id: None,
            uri: percent_encode_zip_uri(name),
            ref_type: None,
            transforms: Vec::new(),
            digest_sha256: digest,
            archive_bytes: Some(data.clone()),
        });
    }

    let sig_xml = build_xades_lta_signature(&references, signer, opts).await?;
    let asic_sig_doc = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">\
           {sig_xml}\
         </asic:XAdESSignatures>"
    )
    .into_bytes();

    // Pick next META-INF/signaturesNNN.xml so co-signing preserves all prior signatures!
    let mut sig_idx = 1usize;
    while entries.contains_key(&format!("META-INF/signatures{sig_idx:03}.xml")) {
        sig_idx += 1;
    }
    entries.insert(format!("META-INF/signatures{sig_idx:03}.xml"), asic_sig_doc);

    write_zip_entries(&entries, true)
}

/// List all user payload files inside an ASiC-E (`.asice`) container (excluding `mimetype` and `META-INF/*`).
pub fn list_asice_payloads(asice_bytes: &[u8]) -> Result<Vec<String>> {
    let entries = read_zip_entries(asice_bytes)?;
    Ok(entries
        .into_keys()
        .filter(|name| name != "mimetype" && !name.starts_with("META-INF/") && !name.ends_with('/'))
        .collect())
}

/// Extract the exact untouched bytes of a payload entry from an ASiC-E (`.asice`) container.
pub fn extract_asice_entry(asice_bytes: &[u8], entry_name: &str) -> Result<Vec<u8>> {
    let entries = read_zip_entries(asice_bytes)?;
    entries.get(entry_name).cloned().ok_or_else(|| {
        FirmaError::Container(format!("No se encontró «{entry_name}» dentro del contenedor ASiC-E"))
    })
}

/// Verify all XAdES signatures inside an ASiC-E (`.asice`) container.
pub fn verify_asice(
    asice_bytes: &[u8],
    ca_pool: &[(String, Vec<u8>)],
) -> Result<Vec<XadesSignatureInfo>> {
    let entries = read_zip_entries(asice_bytes)?;
    let mut results = Vec::new();
    for (name, data) in &entries {
        if name.starts_with("META-INF/")
            && name.contains("signature")
            && name.ends_with(".xml")
        {
            let sigs = verify_xades_signatures_in_xml(data, ca_pool, &|uri| {
                let decoded = percent_decode_uri(uri);
                entries.get(&decoded).or_else(|| entries.get(uri)).cloned()
            })?;
            results.extend(sigs);
        }
    }
    Ok(results)
}

fn build_asice_manifest(file_name: &str) -> String {
    let mime = guess_mime_type(file_name);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" manifest:version=\"1.2\">\
           <manifest:file-entry manifest:full-path=\"/\" manifest:media-type=\"{ASICE_MIMETYPE}\"/>\
           <manifest:file-entry manifest:full-path=\"{}\" manifest:media-type=\"{mime}\"/>\
         </manifest:manifest>",
        xml_escape(file_name)
    )
}

fn guess_mime_type(file_name: &str) -> &'static str {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("doc") => "application/msword",
        Some("xls") => "application/vnd.ms-excel",
        Some("ppt") => "application/vnd.ms-powerpoint",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("txt") => "text/plain",
        Some("csv") => "text/csv",
        Some("json") => "application/json",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

// ============================================================================
// ZIP & URI Helpers
// ============================================================================

fn read_zip_entries(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)
        .map_err(|e| FirmaError::Container(format!("Archivo ZIP/contenedor inválido: {e}")))?;
    let mut entries = BTreeMap::new();
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| FirmaError::Container(format!("Error leyendo entrada ZIP: {e}")))?;
        let name = file.name().to_string();
        if name.ends_with('/') {
            continue;
        }
        let mut data = Vec::with_capacity(file.size() as usize);
        file.read_to_end(&mut data)
            .map_err(|e| FirmaError::Container(format!("Error leyendo bytes ZIP: {e}")))?;
        entries.insert(name, data);
    }
    Ok(entries)
}

fn write_zip_entries(entries: &BTreeMap<String, Vec<u8>>, mimetype_first_stored: bool) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    {
        let mut writer = ZipWriter::new(Cursor::new(&mut buf));
        let stored_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let deflated_opts =
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        if mimetype_first_stored {
            if let Some(mt) = entries.get("mimetype") {
                writer
                    .start_file("mimetype", stored_opts)
                    .map_err(|e| FirmaError::Container(format!("Error escribiendo mimetype: {e}")))?;
                writer
                    .write_all(mt)
                    .map_err(|e| FirmaError::Container(format!("Error escribiendo mimetype: {e}")))?;
            }
        }

        for (name, data) in entries {
            if mimetype_first_stored && name == "mimetype" {
                continue;
            }
            writer
                .start_file(name, deflated_opts)
                .map_err(|e| FirmaError::Container(format!("Error escribiendo {name}: {e}")))?;
            writer
                .write_all(data)
                .map_err(|e| FirmaError::Container(format!("Error escribiendo {name}: {e}")))?;
        }
        writer
            .finish()
            .map_err(|e| FirmaError::Container(format!("Error finalizando ZIP: {e}")))?;
    }
    Ok(buf)
}

fn percent_encode_zip_uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn percent_decode_uri(uri: &str) -> String {
    let bytes = uri.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(val) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""),
                16,
            ) {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ============================================================================
// Crisp Monochrome PNG Stamp Renderer for Word <SignatureInfoV1>
// ============================================================================

/// Render a clean, official monochrome signature stamp PNG (384×116 px) matching our PDF stamp.
/// Uses a compact built-in 5×7 pixel font so it needs zero external font files.
pub fn render_monochrome_stamp_png(
    signer_name: &str,
    date_str: &str,
    reason: Option<&str>,
) -> Result<Vec<u8>> {
    let w = 384u32;
    let h = 116u32;
    let mut img: ImageBuffer<Rgba<u8>, Vec<u8>> =
        ImageBuffer::from_pixel(w, h, Rgba([255, 255, 255, 255]));

    // Subtle 1px slate border + thin left accent bar
    let border = Rgba([180, 190, 204, 255]);
    let accent = Rgba([30, 41, 59, 255]);
    for x in 0..w {
        img.put_pixel(x, 0, border);
        img.put_pixel(x, h - 1, border);
    }
    for y in 0..h {
        img.put_pixel(0, y, border);
        img.put_pixel(w - 1, y, border);
        for ax in 0..4 {
            img.put_pixel(ax, y, accent);
        }
    }

    let muted = Rgba([100, 116, 139, 255]);
    let ink = Rgba([15, 23, 42, 255]);

    draw_text(&mut img, 14, 14, "FIRMADO DIGITALMENTE POR", 1, muted);

    // Signer name (uppercase ASCII fallback for clean bitmap glyphs, wrapped if long)
    let clean_name = to_ascii_upper(signer_name);
    let max_chars_scale2 = 29;
    if clean_name.len() <= max_chars_scale2 {
        draw_text(&mut img, 14, 32, &clean_name, 2, ink);
    } else {
        draw_text(&mut img, 14, 32, &clean_name[..max_chars_scale2.min(clean_name.len())], 2, ink);
    }

    draw_text(&mut img, 14, 60, &format!("FECHA: {date_str}"), 1, muted);
    if let Some(r) = reason.filter(|s| !s.trim().is_empty()) {
        let r_ascii = to_ascii_upper(r);
        let truncated = if r_ascii.len() > 48 {
            format!("MOTIVO: {}...", &r_ascii[..45])
        } else {
            format!("MOTIVO: {r_ascii}")
        };
        draw_text(&mut img, 14, 78, &truncated, 1, muted);
    }
    draw_text(&mut img, 14, 96, "FIRMA DIGITAL COSTA RICA (BCCR / SINPE)", 1, muted);

    let mut png_out = Vec::new();
    let encoder = image::codecs::png::PngEncoder::new(&mut png_out);
    image::ImageEncoder::write_image(
        encoder,
        img.as_raw(),
        w,
        h,
        image::ExtendedColorType::Rgba8,
    )
    .map_err(|e| FirmaError::Container(format!("Error codificando PNG de sello: {e}")))?;

    Ok(png_out)
}

fn to_ascii_upper(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'á' | 'à' | 'ä' | 'â' | 'Á' | 'À' | 'Ä' | 'Â' => 'A',
            'é' | 'è' | 'ë' | 'ê' | 'É' | 'È' | 'Ë' | 'Ê' => 'E',
            'í' | 'ì' | 'ï' | 'î' | 'Í' | 'Ì' | 'Ï' | 'Î' => 'I',
            'ó' | 'ò' | 'ö' | 'ô' | 'Ó' | 'Ò' | 'Ö' | 'Ô' => 'O',
            'ú' | 'ù' | 'ü' | 'û' | 'Ú' | 'Ù' | 'Ü' | 'Û' => 'U',
            'ñ' | 'Ñ' => 'N',
            _ if c.is_ascii() => c.to_ascii_uppercase(),
            _ => ' ',
        })
        .collect()
}

fn draw_text(
    img: &mut ImageBuffer<Rgba<u8>, Vec<u8>>,
    start_x: u32,
    start_y: u32,
    text: &str,
    scale: u32,
    color: Rgba<u8>,
) {
    let mut cx = start_x;
    for ch in text.chars() {
        let glyph = glyph_5x7(ch);
        for (row, bits) in glyph.iter().enumerate() {
            for col in 0..5u32 {
                if (bits >> (4 - col)) & 1 == 1 {
                    for sy in 0..scale {
                        for sx in 0..scale {
                            let px = cx + col * scale + sx;
                            let py = start_y + (row as u32) * scale + sy;
                            if px < img.width() && py < img.height() {
                                img.put_pixel(px, py, color);
                            }
                        }
                    }
                }
            }
        }
        cx += 6 * scale;
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        'A' => [0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'B' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110],
        'C' => [0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110],
        'D' => [0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110],
        'E' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111],
        'F' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000],
        'G' => [0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110],
        'H' => [0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'I' => [0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        'J' => [0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100],
        'K' => [0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001],
        'L' => [0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111],
        'M' => [0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001],
        'N' => [0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001],
        'O' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'P' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000],
        'Q' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101],
        'R' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001],
        'S' => [0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110],
        'T' => [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        'U' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'V' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100],
        'W' => [0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001],
        'X' => [0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001],
        'Y' => [0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100],
        'Z' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111],
        '0' => [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110],
        '1' => [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        '2' => [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
        '3' => [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
        '4' => [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
        '5' => [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
        '6' => [0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110],
        '7' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000],
        '8' => [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
        '9' => [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110],
        '-' => [0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000],
        ':' => [0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000],
        '.' => [0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100],
        '/' => [0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000],
        '(' => [0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010],
        ')' => [0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000],
        _ => [0; 7],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_kind_detection() {
        assert_eq!(DocumentKind::from_path(Path::new("a.pdf")), DocumentKind::Pdf);
        assert_eq!(DocumentKind::from_path(Path::new("a.XML")), DocumentKind::Xml);
        assert_eq!(DocumentKind::from_path(Path::new("a.docx")), DocumentKind::Docx);
        assert_eq!(DocumentKind::from_path(Path::new("a.xlsx")), DocumentKind::Ooxml);
        assert_eq!(DocumentKind::from_path(Path::new("a.odt")), DocumentKind::Odf);
        assert_eq!(DocumentKind::from_path(Path::new("a.asice")), DocumentKind::Asice);
        assert_eq!(DocumentKind::from_path(Path::new("legacy.doc")), DocumentKind::Generic);
        assert_eq!(DocumentKind::from_path(Path::new("photo.png")), DocumentKind::Generic);
    }

    #[test]
    fn docx_signature_line_injection_preserves_sect_pr() {
        let doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Uno</w:t></w:r></w:p><w:p><w:r><w:t>Dos</w:t></w:r></w:p><w:sectPr/></w:body></w:document>"#;
        let updated = inject_docx_signature_line(doc, 120.5, 450.0, 192.0, 58.0, 0, "{TEST-GUID}", "rIdStamp1", "JUAN PEREZ").unwrap();
        let s = String::from_utf8(updated).unwrap();
        assert!(s.contains("xmlns:v="));
        assert!(s.contains("xmlns:o="));
        assert!(s.contains("position:absolute;margin-left:120.5pt;margin-top:450.0pt"));
        assert!(s.contains("o:signatureline"));
        assert!(s.contains("{TEST-GUID}"));
        // Should NOT add an extra <w:p> — stays anchored inside paragraph 0
        assert_eq!(s.matches("<w:p>").count(), 2);
    }

    #[test]
    fn monochrome_stamp_png_valid_header() {
        let png = render_monochrome_stamp_png("ALBERTO MESEN", "2026-12-29 12:00 -06:00", Some("Aprobado")).unwrap();
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
    }
}
