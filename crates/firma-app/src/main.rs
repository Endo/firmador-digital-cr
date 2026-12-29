#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use base64::Engine;
use firma_core::bccr::{resolve_issuer_chain, BCCR_TSA_URL};
use firma_core::card::{extract_cn, list_card_certificates, resolve_pkcs11_path, Pkcs11CardSigner};
use firma_core::health::{check_prerequisites, HealthStatus};
use firma_core::pdf::{sign_pdf_multi_stamp, verify_pdf, SignPdfRequest, StampPlacement};
use serde::{Deserialize, Serialize};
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
    timestamp_ok: bool,
    is_valid_overall: bool,
}

#[derive(Debug, Serialize)]
struct OpenedPdfResponse {
    path: String,
    file_name: String,
    bytes_base64: String,
    existing_signatures: Vec<ExistingSignatureDto>,
}

#[derive(Debug, Deserialize)]
struct StampPlacementInput {
    page: u32,
    x: f32,
    y: f32,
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
            .set_title("Seleccionar documento PDF")
            .add_filter("Documentos PDF", &["pdf"])
            .pick_file()
    })
    .await
    .map_err(|e| format!("Error al abrir diálogo: {e}"))?;

    match picked {
        Some(path) => {
            let res = tokio::task::spawn_blocking(move || read_and_inspect_pdf(&path))
                .await
                .map_err(|e| format!("Error leyendo PDF: {e}"))??;
            Ok(Some(res))
        }
        None => Ok(None),
    }
}

#[tauri::command]
async fn pick_save_pdf_path(default_path: String) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || {
        let p = PathBuf::from(&default_path);
        let mut dlg = rfd::FileDialog::new()
            .set_title("Guardar documento firmado")
            .add_filter("Documentos PDF", &["pdf"]);
        if let Some(dir) = p.parent().filter(|d| d.exists()) {
            dlg = dlg.set_directory(dir);
        }
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            dlg = dlg.set_file_name(name);
        }
        dlg.save_file().map(|out| {
            // Ensure .pdf extension if user typed a bare name
            if out.extension().is_none() {
                out.with_extension("pdf").display().to_string()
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
            })
            .collect()
    };

    let pdf_bytes = std::fs::read(&input_path)
        .map_err(|e| format!("No se pudo leer el PDF de entrada: {e}"))?;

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

    let signed_pdf = sign_pdf_multi_stamp(&pdf_bytes, &signer, &base_req, &placements)
        .await
        .map_err(|e| format!("Error durante el firmado PAdES-B-LTA: {e}"))?;

    let output_path = PathBuf::from(&req.output_path);
    std::fs::write(&output_path, &signed_pdf)
        .map_err(|e| format!("No se pudo guardar el PDF firmado: {e}"))?;

    let signatures_applied = if invisible { 1 } else { placements.len().max(1) };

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

fn read_and_inspect_pdf(path: &Path) -> Result<OpenedPdfResponse, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("No se pudo leer el archivo: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("documento.pdf")
        .to_string();

    let widget_meta = extract_sig_widget_metadata(&bytes);
    let ca_pool = cli::load_ca_pool(None);
    let existing_signatures = match verify_pdf(&bytes, &ca_pool) {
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
                        .map(|cn| cn.strip_suffix("(FIRMA)").unwrap_or(&cn).trim().to_string())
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

                    // Note: `modifications_after_signing` is true whenever a subsequent signature,
                    // /DSS update, or DocTimeStamp is appended — true cryptographic integrity is
                    // `integrity_ok && digest_matches` (ByteRange matches signed CMS digest).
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
                        timestamp_ok,
                        is_valid_overall,
                    }
                })
                .collect()
        }
        Err(_) => Vec::new(),
    };

    let bytes_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);

    Ok(OpenedPdfResponse {
        path: path.display().to_string(),
        file_name,
        bytes_base64,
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
        "certs" | "sign" | "verify" | "help" | "-h" | "--help" | "-V" | "--version"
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

    // If a .pdf file was dropped onto the .exe or passed as arg 1, open it directly in the GUI
    let initial_pdf = args
        .get(1)
        .filter(|a| a.to_lowercase().ends_with(".pdf") && Path::new(a).exists())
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
            open_website
        ])
        .run(tauri::generate_context!())
        .expect("Error al iniciar firmador-digital-cr");
}
