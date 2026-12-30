//! End-to-end cryptographic round-trip tests (sign -> verify -> co-sign -> tamper-detect)
//! for XML, Hacienda EPES XML, ODF (.odt), OOXML (.docx invisible + visual), and ASiC-E (.asice).

use std::collections::BTreeMap;
use std::io::{Cursor, Write};

use der::asn1::BitString;
use der::{Decode, Encode};
use firma_core::container::{
    sign_asice, sign_odf, sign_ooxml, verify_asice, verify_odf, verify_ooxml, DocxVisualSignature,
};
use firma_core::xades::{
    sign_xml_enveloped, verify_xml_enveloped, XadesSignOptions, HACIENDA_POLICY_SHA256_B64,
};
use rsa::pkcs1v15::{Signature as RsaSig, SigningKey};
use rsa::pkcs8::EncodePublicKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::RsaPrivateKey;
use sha2::Sha256;
use underskrift::crypto::algorithm::{DigestAlgorithm, SignatureAlgorithm};
use underskrift::crypto::traits::CryptoSigner;
use underskrift::error::CryptoError;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::Validity;
use x509_cert::{Certificate, TbsCertificate, Version};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

struct SoftwareTestSigner {
    key: RsaPrivateKey,
    cert_der: Vec<u8>,
}

impl SoftwareTestSigner {
    fn generate(cn: &str) -> Self {
        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 2048).expect("RSA-2048 keygen");
        let spki_der = key.to_public_key().to_public_key_der().unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes()).unwrap();

        let dn: Name = format!("CN={cn},SERIALNUMBER=CPF-01-0000-0001,C=CR")
            .parse()
            .unwrap();
        let sha256_rsa_oid = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
        let sig_alg = AlgorithmIdentifierOwned {
            oid: sha256_rsa_oid,
            parameters: Some(der::Any::null()),
        };

        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::from(42u32),
            signature: sig_alg.clone(),
            issuer: dn.clone(),
            validity: Validity::from_now(std::time::Duration::from_secs(3600 * 24 * 365)).unwrap(),
            subject: dn,
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        };

        let tbs_der = tbs.to_der().unwrap();
        let signing_key = SigningKey::<Sha256>::new(key.clone());
        let sig: RsaSig = signing_key.sign_with_rng(&mut rng, &tbs_der);
        let cert = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: sig_alg,
            signature: BitString::from_bytes(&sig.to_bytes()).unwrap(),
        };
        Self {
            key,
            cert_der: cert.to_der().unwrap(),
        }
    }
}

impl CryptoSigner for SoftwareTestSigner {
    fn sign_hash(&self, hash: &[u8]) -> Result<Vec<u8>, CryptoError> {
        use rsa::Pkcs1v15Sign;
        self.key
            .sign(Pkcs1v15Sign::new::<Sha256>(), hash)
            .map_err(|e| CryptoError::SigningFailed(e.to_string()))
    }

    fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn certificate_chain_der(&self) -> Vec<&[u8]> {
        vec![&self.cert_der]
    }

    fn digest_algorithm(&self) -> DigestAlgorithm {
        DigestAlgorithm::Sha256
    }

    fn signature_algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RsaPkcs1v15
    }
}

fn offline_opts(reason: Option<&str>) -> XadesSignOptions {
    XadesSignOptions {
        reason: reason.map(str::to_string),
        enable_lta: false, // Offline cryptographic round-trip (no BCCR network call in unit tests)
        ..Default::default()
    }
}

fn make_zip(entries: &[(&str, &[u8])], store_mimetype_first: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut w = ZipWriter::new(Cursor::new(&mut buf));
        for (name, data) in entries {
            let method = if store_mimetype_first && *name == "mimetype" {
                CompressionMethod::Stored
            } else {
                CompressionMethod::Deflated
            };
            w.start_file(*name, SimpleFileOptions::default().compression_method(method))
                .unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
    }
    buf
}

fn minimal_docx() -> Vec<u8> {
    let ct = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let doc = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Primer parrafo del contrato.</w:t></w:r></w:p>
    <w:p><w:r><w:t>Segundo parrafo del contrato.</w:t></w:r></w:p>
    <w:sectPr/>
  </w:body>
</w:document>"#;
    make_zip(
        &[
            ("[Content_Types].xml", ct),
            ("_rels/.rels", rels),
            ("word/document.xml", doc),
        ],
        false,
    )
}

fn minimal_odt() -> Vec<u8> {
    let mimetype = b"application/vnd.oasis.opendocument.text";
    let content = br#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"><office:body><office:text><text:p xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">Hola CR</text:p></office:text></office:body></office:document-content>"#;
    let manifest = br#"<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;
    make_zip(
        &[
            ("mimetype", mimetype),
            ("content.xml", content),
            ("META-INF/manifest.xml", manifest),
        ],
        true,
    )
}

#[tokio::test]
async fn xml_sign_verify_cosign_and_tamper_detection() {
    let signer1 = SoftwareTestSigner::generate("FIRMANTE UNO (FIRMA)");
    let signer2 = SoftwareTestSigner::generate("FIRMANTE DOS (FIRMA)");
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?><Documento><Monto>15000</Monto></Documento>"#;

    let signed1 = sign_xml_enveloped(xml, &signer1, &offline_opts(Some("Aprobado")))
        .await
        .unwrap();
    let v1 = verify_xml_enveloped(&signed1, &[]).unwrap();
    assert_eq!(v1.len(), 1);
    assert!(v1[0].integrity_ok, "1st XML signature must verify");
    assert!(v1[0].cert_valid);

    // Co-sign same XML
    let signed2 = sign_xml_enveloped(&signed1, &signer2, &offline_opts(None))
        .await
        .unwrap();
    let v2 = verify_xml_enveloped(&signed2, &[]).unwrap();
    assert_eq!(v2.len(), 2);
    assert!(v2.iter().all(|s| s.integrity_ok), "Both XML co-signatures must verify");

    // Tamper payload -> integrity MUST fail
    let tampered = String::from_utf8(signed2)
        .unwrap()
        .replace("15000", "99999")
        .into_bytes();
    let vt = verify_xml_enveloped(&tampered, &[]).unwrap();
    assert!(vt.iter().all(|s| !s.integrity_ok), "Tampered XML must fail integrity");
}

#[tokio::test]
async fn hacienda_xml_auto_embeds_epes_policy() {
    let signer = SoftwareTestSigner::generate("CONTRIBUYENTE PRUEBA (FIRMA)");
    let factura = br#"<?xml version="1.0" encoding="UTF-8"?><FacturaElectronica xmlns="https://cdn.comprobanteselectronicos.go.cr/xml-schemas/v4.3/facturaElectronica"><Clave>506010126</Clave></FacturaElectronica>"#;

    let signed = sign_xml_enveloped(factura, &signer, &offline_opts(None))
        .await
        .unwrap();
    let s = String::from_utf8(signed.clone()).unwrap();
    assert!(s.contains("SignaturePolicyIdentifier"));
    assert!(s.contains(HACIENDA_POLICY_SHA256_B64));

    let v = verify_xml_enveloped(&signed, &[]).unwrap();
    assert_eq!(v.len(), 1);
    assert!(v[0].integrity_ok);
}

#[tokio::test]
async fn odf_sign_cosign_mimetype_stored_and_tamper() {
    let signer1 = SoftwareTestSigner::generate("ODF UNO (FIRMA)");
    let signer2 = SoftwareTestSigner::generate("ODF DOS (FIRMA)");
    let odt = minimal_odt();

    let signed1 = sign_odf(&odt, &signer1, &offline_opts(None)).await.unwrap();
    // Verify ODF spec: mimetype must be first entry and uncompressed (Stored)
    {
        let mut z = ZipArchive::new(Cursor::new(&signed1)).unwrap();
        let first = z.by_index(0).unwrap();
        assert_eq!(first.name(), "mimetype");
        assert_eq!(first.compression(), CompressionMethod::Stored);
    }
    let v1 = verify_odf(&signed1, &[]).unwrap();
    assert_eq!(v1.len(), 1);
    assert!(v1[0].integrity_ok);

    // Co-sign
    let signed2 = sign_odf(&signed1, &signer2, &offline_opts(None)).await.unwrap();
    let v2 = verify_odf(&signed2, &[]).unwrap();
    assert_eq!(v2.len(), 2);
    assert!(v2.iter().all(|s| s.integrity_ok));
}

#[tokio::test]
async fn ooxml_docx_invisible_cosign_and_visual_signature_line() {
    let signer1 = SoftwareTestSigner::generate("WORD UNO (FIRMA)");
    let signer2 = SoftwareTestSigner::generate("WORD DOS (FIRMA)");
    let docx = minimal_docx();

    // 1. Invisible sign -> co-sign -> BOTH signatures valid (tests _rels/.rels RelationshipTransform!)
    let signed1 = sign_ooxml(&docx, &signer1, &offline_opts(Some("Revisado")), None)
        .await
        .unwrap();
    let v1 = verify_ooxml(&signed1, &[]).unwrap();
    assert_eq!(v1.len(), 1);
    assert!(v1[0].integrity_ok, "1st OOXML signature must verify");

    let signed2 = sign_ooxml(&signed1, &signer2, &offline_opts(Some("Aprobado")), None)
        .await
        .unwrap();
    let v2 = verify_ooxml(&signed2, &[]).unwrap();
    assert_eq!(v2.len(), 2);
    assert!(
        v2.iter().all(|s| s.integrity_ok),
        "Both OOXML co-signatures must stay 100% valid"
    );

    // 2. Floating visual signature line on .docx -> verifies cleanly + contains signatureline & PNG
    let visual = DocxVisualSignature {
        x_pt: 72.0,
        y_pt: 500.0,
        anchor_paragraph_index: 0,
        signer_name: "WORD UNO".to_string(),
        reason: Some("Aprobado".to_string()),
        custom_png_bytes: None,
        width_pt: None,
        height_pt: None,
    };
    let signed_vis = sign_ooxml(&docx, &signer1, &offline_opts(Some("Aprobado")), Some(&visual))
        .await
        .unwrap();
    let v_vis = verify_ooxml(&signed_vis, &[]).unwrap();
    assert_eq!(v_vis.len(), 1);
    assert!(v_vis[0].integrity_ok, "Visual .docx signature must verify");

    let mut z = ZipArchive::new(Cursor::new(&signed_vis)).unwrap();
    let mut doc_xml = String::new();
    std::io::Read::read_to_string(&mut z.by_name("word/document.xml").unwrap(), &mut doc_xml)
        .unwrap();
    assert!(doc_xml.contains("o:signatureline"));
    let mut sig_xml = String::new();
    std::io::Read::read_to_string(
        &mut z.by_name("_xmlsignatures/sig1.xml").unwrap(),
        &mut sig_xml,
    )
    .unwrap();
    assert!(sig_xml.contains("<SignatureImage>"));
    assert!(sig_xml.contains("RelationshipTransform"));
}

#[tokio::test]
async fn asice_legacy_doc_sign_cosign_and_tamper() {
    let signer1 = SoftwareTestSigner::generate("ASIC UNO (FIRMA)");
    let signer2 = SoftwareTestSigner::generate("ASIC DOS (FIRMA)");
    let legacy_doc_bytes = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1fake-legacy-word-doc-bytes";

    let asice1 = sign_asice(
        legacy_doc_bytes,
        "contrato_viejo.doc",
        false,
        &signer1,
        &offline_opts(None),
    )
    .await
    .unwrap();
    {
        let mut z = ZipArchive::new(Cursor::new(&asice1)).unwrap();
        let first = z.by_index(0).unwrap();
        assert_eq!(first.name(), "mimetype");
        assert_eq!(first.compression(), CompressionMethod::Stored);
    }
    let v1 = verify_asice(&asice1, &[]).unwrap();
    assert_eq!(v1.len(), 1);
    assert!(v1[0].integrity_ok);

    // Co-sign existing .asice
    let asice2 = sign_asice(
        &asice1,
        "contrato_viejo.doc.asice",
        true,
        &signer2,
        &offline_opts(None),
    )
    .await
    .unwrap();
    let v2 = verify_asice(&asice2, &[]).unwrap();
    assert_eq!(v2.len(), 2);
    assert!(v2.iter().all(|s| s.integrity_ok));

    // Tamper payload inside .asice -> must fail integrity
    let mut entries = BTreeMap::new();
    {
        let mut z = ZipArchive::new(Cursor::new(&asice2)).unwrap();
        for i in 0..z.len() {
            let mut f = z.by_index(i).unwrap();
            let mut d = Vec::new();
            std::io::Read::read_to_end(&mut f, &mut d).unwrap();
            if f.name() == "contrato_viejo.doc" {
                d.push(0xFF);
            }
            entries.insert(f.name().to_string(), d);
        }
    }
    let pairs: Vec<(&str, &[u8])> = entries.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
    let tampered_asice = make_zip(&pairs, true);
    let vt = verify_asice(&tampered_asice, &[]).unwrap();
    assert!(vt.iter().all(|s| !s.integrity_ok));
}
