#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use base64::Engine;
use firma_core::bccr::{resolve_issuer_chain, BCCR_TSA_URL};
use firma_core::card::{extract_cn, list_card_certificates, resolve_pkcs11_path, Pkcs11CardSigner};
use firma_core::container::{
    extract_asice_entry, list_asice_payloads, sign_asice, sign_odf, sign_ooxml, verify_asice,
    verify_odf, verify_ooxml, DocumentKind, DocxVisualSignature,
};
use firma_core::health::{check_prerequisites, HealthStatus};
use firma_core::pdf::{sign_pdf_multi_stamp, verify_pdf, SignPdfRequest, StampPlacement};
use firma_core::xades::{
    sign_xml_enveloped, verify_xml_enveloped, XadesSignOptions, XadesSignatureInfo,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::State;
use zeroize::Zeroizing;

struct AppState {
    initial_pdf_path: Mutex<Option<String>>,
}

#[derive(Debug, Serialize)]
struct ExistingSignatureDto {
    field_name: String,
    signer_name: Option<String>,
    signer_id: Option<String>,
    signing_time: Option<String>,
    reason: Option<String>,
    page: Option<u32>,
    rect: Option<[f32; 4]>,
    status: String,
    pades_level: String,
    integrity_ok: bool,
    cert_valid: bool,
    chain_trusted: bool,
    trust_anchor: Option<String>,
    is_hacienda_atv: bool,
    timestamp_ok: bool,
    is_valid_overall: bool,
}

#[derive(Debug, Serialize)]
struct OpenedPdfResponse {
    path: String,
    file_name: String,
    file_kind: String,
    format_label: String,
    file_size: u64,
    sha256_hex: String,
    bytes_base64: String,
    asice_entries: Vec<String>,
    existing_signatures: Vec<ExistingSignatureDto>,
}

#[derive(Debug, Deserialize)]
struct StampPlacementInput {
    page: u32,
    x: f32,
    y: f32,
    #[serde(default)]
    width_pt: Option<f32>,
    #[serde(default)]
    height_pt: Option<f32>,
}

#[derive(Debug, Deserialize)]
struct DocxVisualInput {
    x_pt: f32,
    y_pt: f32,
    anchor_paragraph_index: usize,
    #[serde(default)]
    stamp_png_base64: Option<String>,
    #[serde(default)]
    width_pt: Option<f32>,
    #[serde(default)]
    height_pt: Option<f32>,
}

#[derive(Debug, Deserialize)]
struct SignDocumentRequest {
    input_path: String,
    output_path: String,
    pin: String,
    slot_index: Option<usize>,
    pkcs11_path: Option<String>,
    reason: Option<String>,
    invisible: bool,
    placements: Vec<StampPlacementInput>,
    #[serde(default)]
    docx_visual: Option<DocxVisualInput>,
}

#[derive(Debug, Serialize)]
struct SignResult {
    output_path: String,
    signatures_applied: usize,
}

#[tauri::command]
async fn check_health() -> Result<HealthStatus, String> {
    tokio::task::spawn_blocking(|| check_prerequisites(None))
        .await
        .map_err(|e| format!("Error al verificar estado: {e}"))
}

#[tauri::command]
async fn pick_and_open_pdf() -> Result<Option<OpenedPdfResponse>, String> {
    let picked = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("Seleccionar archivo para firmar")
            .add_filter(
                "Documentos compatibles",
                &[
                    "pdf", "docx", "xlsx", "pptx", "odt", "ods", "odp", "xml", "asice", "doc",
                    "xls", "ppt",
                ],
            )
            .add_filter("Todos los archivos", &["*"])
            .pick_file()
    })
    .await
    .map_err(|e| format!("Error al abrir diálogo: {e}"))?;

    match picked {
        Some(path) => {
            let res = tokio::task::spawn_blocking(move || read_and_inspect_pdf(&path))
                .await
                .map_err(|e| format!("Error leyendo archivo: {e}"))??;
            Ok(Some(res))
        }
        None => Ok(None),
    }
}

#[tauri::command]
async fn pick_save_pdf_path(default_path: String) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || {
        let p = PathBuf::from(&default_path);
        let kind = DocumentKind::from_path(&p);
        let orig_name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("documento");

        let (default_name, target_ext, filter_label): (String, String, &str) = match kind {
            DocumentKind::Generic => (
                format!("{orig_name}.asice"),
                "asice".to_string(),
                "Contenedor firmado ASiC-E",
            ),
            DocumentKind::Pdf => (orig_name.to_string(), "pdf".to_string(), "Documentos PDF"),
            DocumentKind::Xml => (orig_name.to_string(), "xml".to_string(), "Documentos XML"),
            DocumentKind::Docx => (orig_name.to_string(), "docx".to_string(), "Documentos Word"),
            DocumentKind::Ooxml => {
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("xlsx")
                    .to_ascii_lowercase();
                (orig_name.to_string(), ext, "Documentos Office")
            }
            DocumentKind::Odf => {
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("odt")
                    .to_ascii_lowercase();
                (orig_name.to_string(), ext, "Documentos OpenDocument")
            }
            DocumentKind::Asice => (
                orig_name.to_string(),
                "asice".to_string(),
                "Contenedor firmado ASiC-E",
            ),
        };

        let mut dlg = rfd::FileDialog::new()
            .set_title("Guardar documento firmado")
            .add_filter(filter_label, &[target_ext.as_str()]);
        if let Some(dir) = p.parent().filter(|d| d.exists()) {
            dlg = dlg.set_directory(dir);
        }
        dlg = dlg.set_file_name(&default_name);

        dlg.save_file().map(|out| {
            if out.extension().is_none() {
                out.with_extension(&target_ext).display().to_string()
            } else {
                out.display().to_string()
            }
        })
    })
    .await
    .map_err(|e| format!("Error al abrir diálogo de guardado: {e}"))
}

#[tauri::command]
async fn open_pdf_path(path: String) -> Result<OpenedPdfResponse, String> {
    let pb = PathBuf::from(path);
    tokio::task::spawn_blocking(move || read_and_inspect_pdf(&pb))
        .await
        .map_err(|e| format!("Error leyendo PDF: {e}"))?
}

#[tauri::command]
fn get_initial_pdf_path(state: State<'_, AppState>) -> Option<String> {
    state.initial_pdf_path.lock().ok().and_then(|mut g| g.take())
}

#[tauri::command]
async fn sign_pdf_document(req: SignDocumentRequest) -> Result<SignResult, String> {
    // Wrap PIN in Zeroizing immediately so it is wiped from RAM on drop.
    let pin = Zeroizing::new(req.pin);
    let input_path = PathBuf::from(&req.input_path);
    let slot = req.slot_index;
    let reason = req.reason.clone();
    let invisible = req.invisible;
    let placements: Vec<StampPlacement> = if invisible {
        Vec::new()
    } else {
        req.placements
            .iter()
            .map(|p| StampPlacement {
                page: p.page,
                x: p.x,
                y: p.y,
                width_pt: p.width_pt,
                height_pt: p.height_pt,
            })
            .collect()
    };

    let file_bytes = std::fs::read(&input_path).map_err(|e| friendly_read_error(&e))?;
    let kind = DocumentKind::from_path(&input_path);
    let file_name = input_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("documento")
        .to_string();

    let lib_path = resolve_pkcs11_path(req.pkcs11_path.as_deref())
        .map_err(|e| format!("Drivers de Firma Digital no encontrados: {e}"))?;
    let ca_pool = cli::load_ca_pool(None);

    let certs = list_card_certificates(&lib_path)
        .map_err(|e| format!("No se pudo leer la tarjeta inteligente: {e}"))?;
    let signing_cert = certs
        .iter()
        .find(|c| c.is_signing_cert && slot.map_or(true, |s| c.slot_index == s))
        .ok_or_else(|| "No se encontró un certificado (FIRMA) en la tarjeta seleccionada.".to_string())?;

    let extra_chain = resolve_issuer_chain(&signing_cert.cert_der, &ca_pool);

    // Single-attempt PKCS#11 login (NEVER retry on wrong PIN to protect 3-strike lockout)
    let signer = Pkcs11CardSigner::open(&lib_path, pin, slot, extra_chain).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("PIN_INCORRECT") || msg.contains("PinIncorrect") {
            "PIN incorrecto. Verifique su clave antes de volver a intentar.".to_string()
        } else if msg.contains("PIN_LOCKED") || msg.contains("PinLocked") {
            "Tarjeta bloqueada por intentos fallidos de PIN.".to_string()
        } else {
            format!("Error al acceder a la tarjeta: {msg}")
        }
    })?;

    let signed_bytes = match kind {
        DocumentKind::Pdf => {
            let base_req = SignPdfRequest {
                page: 1,
                rect: None,
                signer_name: signer.signer_cn().to_string(),
                reason,
                location: Some("Costa Rica".to_string()),
                tsa_url: BCCR_TSA_URL.to_string(),
                enable_lta: true,
                ca_pool,
            };
            sign_pdf_multi_stamp(&file_bytes, &signer, &base_req, &placements)
                .await
                .map_err(|e| friendly_sign_error("PAdES-B-LTA", &e.to_string()))?
        }
        DocumentKind::Xml => {
            let opts = XadesSignOptions {
                reason,
                location: Some("Costa Rica".to_string()),
                tsa_url: BCCR_TSA_URL.to_string(),
                enable_lta: true,
                ca_pool,
                ..Default::default()
            };
            sign_xml_enveloped(&file_bytes, &signer, &opts)
                .await
                .map_err(|e| friendly_sign_error("XML XAdES-B-LTA", &e.to_string()))?
        }
        DocumentKind::Odf => {
            let opts = XadesSignOptions {
                reason,
                location: Some("Costa Rica".to_string()),
                tsa_url: BCCR_TSA_URL.to_string(),
                enable_lta: true,
                ca_pool,
                ..Default::default()
            };
            sign_odf(&file_bytes, &signer, &opts)
                .await
                .map_err(|e| friendly_sign_error("ODF XAdES-B-LTA", &e.to_string()))?
        }
        DocumentKind::Docx | DocumentKind::Ooxml => {
            let opts = XadesSignOptions {
                reason: reason.clone(),
                location: Some("Costa Rica".to_string()),
                tsa_url: BCCR_TSA_URL.to_string(),
                enable_lta: true,
                ca_pool,
                ..Default::default()
            };
            let docx_visual = if kind == DocumentKind::Docx && !invisible {
                req.docx_visual.map(|v| {
                    let custom_png_bytes = v.stamp_png_base64.and_then(|b64| {
                        base64::engine::general_purpose::STANDARD.decode(b64).ok()
                    });
                    DocxVisualSignature {
                        x_pt: v.x_pt,
                        y_pt: v.y_pt,
                        anchor_paragraph_index: v.anchor_paragraph_index,
                        signer_name: signer.signer_cn().to_string(),
                        reason,
                        custom_png_bytes,
                        width_pt: v.width_pt,
                        height_pt: v.height_pt,
                    }
                })
            } else {
                None
            };
            sign_ooxml(&file_bytes, &signer, &opts, docx_visual.as_ref())
                .await
                .map_err(|e| friendly_sign_error("OOXML XAdES-X-L", &e.to_string()))?
        }
        DocumentKind::Asice | DocumentKind::Generic => {
            let opts = XadesSignOptions {
                reason,
                location: Some("Costa Rica".to_string()),
                tsa_url: BCCR_TSA_URL.to_string(),
                enable_lta: true,
                ca_pool,
                ..Default::default()
            };
            sign_asice(
                &file_bytes,
                &file_name,
                kind == DocumentKind::Asice,
                &signer,
                &opts,
            )
            .await
            .map_err(|e| friendly_sign_error("ASiC-E", &e.to_string()))?
        }
    };

    let output_path = PathBuf::from(&req.output_path);
    std::fs::write(&output_path, &signed_bytes).map_err(|e| friendly_save_error(&e))?;

    let signatures_applied = if kind == DocumentKind::Pdf && !invisible {
        placements.len().max(1)
    } else {
        1
    };

    Ok(SignResult {
        output_path: output_path.display().to_string(),
        signatures_applied,
    })
}

#[tauri::command]
fn reveal_in_explorer(path: String) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let resolved = std::fs::canonicalize(&path)
            .map(|p| {
                let s = p.display().to_string();
                s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
            })
            .unwrap_or(path);
        Command::new("explorer.exe")
            .raw_arg(format!("/select,\"{resolved}\""))
            .spawn()
            .map_err(|e| format!("No se pudo abrir el Explorador: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
fn open_website() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        Command::new("cmd")
            .args(["/C", "start", "", "https://firmador.andy42.com"])
            .spawn()
            .map_err(|e| format!("No se pudo abrir el sitio web: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
async fn extract_asice_file(
    asice_path: String,
    entry_name: String,
) -> Result<Option<String>, String> {
    let asice_pb = PathBuf::from(&asice_path);
    let asice_bytes = std::fs::read(&asice_pb).map_err(|e| friendly_read_error(&e))?;
    let payload_bytes = extract_asice_entry(&asice_bytes, &entry_name)
        .map_err(|e| format!("No se pudo extraer el archivo: {e}"))?;

    let default_dir = asice_pb.parent().map(|p| p.to_path_buf());
    let file_only = Path::new(&entry_name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&entry_name)
        .to_string();

    let picked = tokio::task::spawn_blocking(move || {
        let mut dlg = rfd::FileDialog::new()
            .set_title("Extraer archivo original")
            .set_file_name(&file_only);
        if let Some(dir) = default_dir.filter(|d| d.exists()) {
            dlg = dlg.set_directory(dir);
        }
        dlg.save_file()
    })
    .await
    .map_err(|e| format!("Error al abrir diálogo de guardado: {e}"))?;

    match picked {
        Some(dest) => {
            std::fs::write(&dest, &payload_bytes).map_err(|e| friendly_save_error(&e))?;
            Ok(Some(dest.display().to_string()))
        }
        None => Ok(None),
    }
}

#[tauri::command]
fn focus_main_window(window: tauri::Window) {
    let _ = window.unminimize();
    let _ = window.set_focus();
}

#[tauri::command]
fn open_in_default_viewer(path: String) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        Command::new("cmd")
            .args(["/C", "start", "", &path])
            .spawn()
            .map_err(|e| format!("No se pudo abrir el documento: {e}"))?;
    }
    Ok(())
}

fn friendly_sign_error(format_name: &str, raw: &str) -> String {
    if raw.contains("PIN_INCORRECT") {
        return "PIN incorrecto. Verifique su PIN (recuerde: la tarjeta se bloquea tras 3 intentos fallidos).".to_string();
    }
    if raw.contains("PIN_LOCKED") {
        return "Tarjeta bloqueada por demasiados intentos fallidos de PIN.".to_string();
    }
    if raw.contains("SignInit")
        || raw.contains("Some horrible, unrecoverable error")
        || raw.contains("GeneralError")
        || raw.contains("CKR_GENERAL_ERROR")
    {
        return "El controlador de la tarjeta inteligente rechazó la operación de firma (error de driver/licencia PKCS#11). Reinstale o actualice los controladores oficiales de Firma Digital o desconecte y vuelva a conectar el lector.".to_string();
    }
    format!("Error durante el firmado {format_name}: {raw}")
}

fn friendly_save_error(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(32) | Some(33) => {
            "No se pudo guardar el archivo porque está abierto en otro programa (por ejemplo Word o un lector de PDF). Ciérrelo e intente nuevamente.".to_string()
        }
        Some(5) => {
            "No tiene permisos para guardar en la carpeta seleccionada. Elija otra ubicación.".to_string()
        }
        _ => match e.kind() {
            std::io::ErrorKind::PermissionDenied => {
                "No tiene permisos para guardar en esta ubicación. Seleccione otra carpeta.".to_string()
            }
            std::io::ErrorKind::NotFound => {
                "No se encontró la carpeta de destino seleccionada.".to_string()
            }
            _ => "No se pudo guardar el documento firmado. Verifique que el archivo no esté abierto en otro programa.".to_string(),
        },
    }
}

fn friendly_read_error(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(32) | Some(33) => {
            "No se pudo leer el archivo porque está bloqueado por otro programa. Ciérrelo e intente nuevamente.".to_string()
        }
        _ => match e.kind() {
            std::io::ErrorKind::NotFound => "El archivo seleccionado ya no existe o fue movido.".to_string(),
            std::io::ErrorKind::PermissionDenied => "No tiene permisos para leer el archivo seleccionado.".to_string(),
            _ => "No se pudo leer el archivo seleccionado.".to_string(),
        },
    }
}

fn xades_to_dto(s: XadesSignatureInfo) -> ExistingSignatureDto {
    let clean_name = s
        .signer_name
        .map(|cn| cn.strip_suffix("(FIRMA)").unwrap_or(&cn).trim().to_string());
    ExistingSignatureDto {
        field_name: s.signature_id,
        signer_name: clean_name,
        signer_id: s.signer_id,
        signing_time: s.signing_time,
        reason: s.reason,
        page: None,
        rect: None,
        status: if s.is_valid_overall {
            "Válida".to_string()
        } else {
            "Inválida".to_string()
        },
        pades_level: s.level,
        integrity_ok: s.integrity_ok,
        cert_valid: s.cert_valid,
        chain_trusted: s.chain_trusted,
        trust_anchor: s.trust_anchor,
        is_hacienda_atv: s.is_hacienda_atv,
        timestamp_ok: s.timestamp_ok,
        is_valid_overall: s.is_valid_overall,
    }
}

fn read_and_inspect_pdf(path: &Path) -> Result<OpenedPdfResponse, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("No se pudo leer el archivo: {e}"))?;
    let file_size = bytes.len() as u64;
    let sha256_hex = hex::encode(Sha256::digest(&bytes));
    let kind = DocumentKind::from_path(path);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("documento")
        .to_string();

    let ca_pool = cli::load_ca_pool(None);
    let existing_signatures: Vec<ExistingSignatureDto> = match kind {
        DocumentKind::Pdf => {
            let widget_meta = extract_sig_widget_metadata(&bytes);
            match verify_pdf(&bytes, &ca_pool) {
                Ok(report) => {
                    let has_doc_timestamp = report
                        .signatures
                        .iter()
                        .any(|s| format!("{:?}", s.signature_type) == "DocTimestamp");

                    report
                        .signatures
                        .into_iter()
                        .filter(|s| format!("{:?}", s.signature_type) != "DocTimestamp")
                        .map(|s| {
                            let raw_signer = s.signer_name.clone().unwrap_or_default();
                            let signer_id = extract_serial_number(&raw_signer);
                            let clean_name = extract_cn(&raw_signer)
                                .map(|cn| {
                                    cn.strip_suffix("(FIRMA)").unwrap_or(&cn).trim().to_string()
                                })
                                .or(s.signer_name.clone());

                            let pades_raw = format!("{:?}", s.pades_level);
                            let timestamp_ok = has_doc_timestamp
                                || matches!(pades_raw.as_str(), "BT" | "BLT" | "BLTA");
                            let pades_label = if has_doc_timestamp && s.chain_trusted {
                                "PAdES-B-LTA".to_string()
                            } else {
                                match pades_raw.as_str() {
                                    "BLTA" => "PAdES-B-LTA".to_string(),
                                    "BLT" => "PAdES-B-LT".to_string(),
                                    "BT" => "PAdES-B-T".to_string(),
                                    "BB" => "PAdES-B-B".to_string(),
                                    other => other.to_string(),
                                }
                            };

                            let integrity_ok = s.integrity_ok && s.digest_matches;
                            let cert_valid = format!("{:?}", s.certificate_validity) == "Valid";
                            let chain_trusted = s.chain_trusted;
                            let is_valid_overall = integrity_ok && cert_valid && chain_trusted;
                            let trust_anchor = s
                                .trust_anchor
                                .as_deref()
                                .map(|a| extract_cn(a).unwrap_or_else(|| a.to_string()));

                            let (page, rect, reason) = widget_meta
                                .get(&s.field_name)
                                .cloned()
                                .unwrap_or((None, None, None));

                            ExistingSignatureDto {
                                field_name: s.field_name,
                                signer_name: clean_name,
                                signer_id,
                                signing_time: s.signing_time,
                                reason,
                                page,
                                rect,
                                status: if is_valid_overall {
                                    "Válida".to_string()
                                } else {
                                    "Inválida".to_string()
                                },
                                pades_level: pades_label,
                                integrity_ok,
                                cert_valid,
                                chain_trusted,
                                trust_anchor,
                                is_hacienda_atv: false,
                                timestamp_ok,
                                is_valid_overall,
                            }
                        })
                        .collect()
                }
                Err(_) => Vec::new(),
            }
        }
        DocumentKind::Xml => verify_xml_enveloped(&bytes, &ca_pool)
            .unwrap_or_default()
            .into_iter()
            .map(xades_to_dto)
            .collect(),
        DocumentKind::Odf => verify_odf(&bytes, &ca_pool)
            .unwrap_or_default()
            .into_iter()
            .map(xades_to_dto)
            .collect(),
        DocumentKind::Docx | DocumentKind::Ooxml => verify_ooxml(&bytes, &ca_pool)
            .unwrap_or_default()
            .into_iter()
            .map(xades_to_dto)
            .collect(),
        DocumentKind::Asice => verify_asice(&bytes, &ca_pool)
            .unwrap_or_default()
            .into_iter()
            .map(xades_to_dto)
            .collect(),
        DocumentKind::Generic => Vec::new(),
    };

    // Only base64-encode full document bytes for visual renderers (.pdf and .docx)
    let bytes_base64 = if matches!(kind, DocumentKind::Pdf | DocumentKind::Docx) {
        base64::engine::general_purpose::STANDARD.encode(&bytes)
    } else {
        String::new()
    };

    let asice_entries = if kind == DocumentKind::Asice {
        list_asice_payloads(&bytes).unwrap_or_default()
    } else {
        Vec::new()
    };

    Ok(OpenedPdfResponse {
        path: path.display().to_string(),
        file_name,
        file_kind: kind.as_str().to_string(),
        format_label: kind.format_label().to_string(),
        file_size,
        sha256_hex,
        bytes_base64,
        asice_entries,
        existing_signatures,
    })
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

/// Extract `(page_1based, [llx, lly, urx, ury], reason)` for every signature widget annotation in the PDF.
fn extract_sig_widget_metadata(
    pdf_bytes: &[u8],
) -> std::collections::HashMap<String, (Option<u32>, Option<[f32; 4]>, Option<String>)> {
    use lopdf::{Document, Object};
    let mut map = std::collections::HashMap::new();
    let Ok(doc) = Document::load_mem(pdf_bytes) else {
        return map;
    };

    let pdf_str = |obj: &Object| -> Option<String> {
        match obj {
            Object::String(bytes, _) => {
                if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
                    let u16s: Vec<u16> = bytes[2..]
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    Some(String::from_utf16_lossy(&u16s))
                } else {
                    Some(String::from_utf8_lossy(bytes).to_string())
                }
            }
            _ => None,
        }
    };

    let pdf_num = |obj: &Object| -> Option<f32> {
        match obj {
            Object::Real(f) => Some(*f),
            Object::Integer(i) => Some(*i as f32),
            _ => None,
        }
    };

    for (page_num, page_id) in doc.get_pages() {
        let Ok(page_dict) = doc.get_dictionary(page_id) else {
            continue;
        };
        let annots = match page_dict.get(b"Annots") {
            Ok(Object::Array(arr)) => arr.clone(),
            Ok(Object::Reference(rid)) => match doc.get_object(*rid) {
                Ok(Object::Array(arr)) => arr.clone(),
                _ => continue,
            },
            _ => continue,
        };

        for annot_ref in annots {
            let Ok(annot_id) = annot_ref.as_reference() else {
                continue;
            };
            let Ok(annot) = doc.get_dictionary(annot_id) else {
                continue;
            };

            let parent = annot
                .get(b"Parent")
                .ok()
                .and_then(|o| o.as_reference().ok())
                .and_then(|pid| doc.get_dictionary(pid).ok());

            let ft = annot
                .get(b"FT")
                .ok()
                .or_else(|| parent.and_then(|p| p.get(b"FT").ok()));
            let is_sig = matches!(ft, Some(Object::Name(n)) if n.as_slice() == b"Sig");
            if !is_sig {
                continue;
            }

            let field_name = annot
                .get(b"T")
                .ok()
                .or_else(|| parent.and_then(|p| p.get(b"T").ok()))
                .and_then(&pdf_str);
            let Some(field_name) = field_name else {
                continue;
            };

            let rect = annot.get(b"Rect").ok().and_then(|o| {
                if let Object::Array(nums) = o {
                    if nums.len() == 4 {
                        let r = [
                            pdf_num(&nums[0])?,
                            pdf_num(&nums[1])?,
                            pdf_num(&nums[2])?,
                            pdf_num(&nums[3])?,
                        ];
                        if (r[2] - r[0]).abs() > 2.0 && (r[3] - r[1]).abs() > 2.0 {
                            return Some(r);
                        }
                    }
                }
                None
            });

            let v_dict = annot
                .get(b"V")
                .ok()
                .or_else(|| parent.and_then(|p| p.get(b"V").ok()))
                .and_then(|o| match o {
                    Object::Reference(vid) => doc.get_dictionary(*vid).ok(),
                    Object::Dictionary(d) => Some(d),
                    _ => None,
                });

            let reason = v_dict
                .and_then(|v| v.get(b"Reason").ok())
                .and_then(&pdf_str)
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty());

            map.insert(field_name, (Some(page_num), rect, reason));
        }
    }

    map
}

fn is_cli_invocation(args: &[String]) -> bool {
    let Some(first) = args.get(1) else {
        return false;
    };
    matches!(
        first.as_str(),
        "certs" | "sign" | "verify" | "extract" | "help" | "-h" | "--help" | "-V" | "--version"
    )
}

#[cfg(target_os = "windows")]
fn attach_parent_console() {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Dual-mode: if invoked with CLI subcommands, attach to parent console and run headlessly
    if is_cli_invocation(&args) {
        #[cfg(target_os = "windows")]
        attach_parent_console();

        if let Err(err) = cli::run_cli() {
            eprintln!("Error: {err:#}");
            std::process::exit(1);
        }
        return;
    }

    // If any file was dropped onto the .exe or passed as arg 1, open it directly in the GUI
    let initial_pdf = args
        .get(1)
        .filter(|a| Path::new(a).is_file())
        .cloned();

    tauri::Builder::default()
        .manage(AppState {
            initial_pdf_path: Mutex::new(initial_pdf),
        })
        .invoke_handler(tauri::generate_handler![
            check_health,
            pick_and_open_pdf,
            pick_save_pdf_path,
            open_pdf_path,
            get_initial_pdf_path,
            sign_pdf_document,
            reveal_in_explorer,
            open_in_default_viewer,
            open_website,
            extract_asice_file,
            focus_main_window
        ])
        .run(tauri::generate_context!())
        .expect("Error al iniciar firmador-digital-cr");
}
