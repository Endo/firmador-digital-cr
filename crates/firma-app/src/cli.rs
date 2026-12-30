use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use firma_core::bccr::{load_local_ca_certs, resolve_issuer_chain, BCCR_TSA_URL};
use firma_core::card::{list_card_certificates, resolve_pkcs11_path, Pkcs11CardSigner};
use firma_core::container::{
    extract_asice_entry, list_asice_payloads, sign_asice, sign_odf, sign_ooxml, verify_asice,
    verify_odf, verify_ooxml, DocumentKind, DocxVisualSignature,
};
use firma_core::pdf::{sign_pdf_one_step, stamp_rect_at, verify_pdf, SignPdfRequest};
use firma_core::xades::{sign_xml_enveloped, verify_xml_enveloped, XadesSignOptions};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "firmador-digital-cr",
    version,
    about = "Firmador universal nativo (PDF PAdES-B-LTA, Word/Office OOXML, ODF, XML XAdES-B-LTA y ASiC-E) para Firma Digital de Costa Rica (BCCR/SINPE)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Lista lectores de tarjeta inteligente y certificados detectados
    Certs {
        /// Ruta opcional a la librería PKCS#11 (por defecto usa los drivers del BCCR)
        #[arg(long)]
        pkcs11: Option<String>,
    },
    /// Firma digitalmente cualquier documento (.pdf, .docx, .xlsx, .pptx, .odt, .xml, .asice u otro -> .asice)
    Sign {
        /// Ruta del archivo de entrada (.pdf, .docx, .xlsx, .pptx, .odt, .ods, .odp, .xml, .asice o cualquier archivo)
        input: PathBuf,
        /// Ruta del archivo de salida (por defecto <entrada>_firmado.<ext> o <archivo>.asice)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Número de página (base 1) para la firma visible en PDF
        #[arg(long, default_value_t = 1)]
        page: u32,
        /// Posición del sello x,y en puntos (PDF: desde abajo-izquierda; Word .docx: flotante desde arriba-izquierda)
        #[arg(long)]
        pos: Option<String>,
        /// Rectángulo personalizado llx,lly,urx,ury en puntos PDF (reemplaza --pos)
        #[arg(long)]
        rect: Option<String>,
        /// Crea una firma criptográfica oculta (sin sello visual; preserva firmas previas en PDF y Word)
        #[arg(long)]
        invisible: bool,
        /// Razón opcional de la firma
        #[arg(long)]
        reason: Option<String>,
        /// Ubicación opcional
        #[arg(long, default_value = "Costa Rica")]
        location: String,
        /// Omite LTV y estampa BCCR (solo nivel básico B-B para pruebas sin conexión)
        #[arg(long)]
        no_lta: bool,
        /// URL TSA personalizada (por defecto TSA SINPE del BCCR)
        #[arg(long, default_value = BCCR_TSA_URL)]
        tsa: String,
        /// Índice del lector/slot (base 0) si hay varias tarjetas conectadas
        #[arg(long)]
        slot: Option<usize>,
        /// Ruta opcional a la librería PKCS#11
        #[arg(long)]
        pkcs11: Option<String>,
        /// Carpeta opcional con certificados CA del BCCR
        #[arg(long)]
        certs_dir: Option<PathBuf>,
    },
    /// Inspecciona y verifica las firmas contenidas en un archivo (.pdf, .docx, .xlsx, .pptx, .odt, .xml, .asice)
    Verify {
        /// Ruta del archivo firmado
        input: PathBuf,
        /// Carpeta opcional con certificados CA del BCCR
        #[arg(long)]
        certs_dir: Option<PathBuf>,
    },
    /// Extrae el archivo original intacto contenido dentro de un contenedor firmado .asice
    Extract {
        /// Ruta del contenedor .asice
        input: PathBuf,
        /// Carpeta de destino (por defecto la misma carpeta del .asice)
        #[arg(short, long)]
        output_dir: Option<PathBuf>,
    },
}

pub fn run_cli() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        match cli.command {
            Commands::Certs { pkcs11 } => cmd_certs(pkcs11.as_deref()),
            Commands::Sign {
                input,
                output,
                page,
                pos,
                rect,
                invisible,
                reason,
                location,
                no_lta,
                tsa,
                slot,
                pkcs11,
                certs_dir,
            } => {
                cmd_sign(
                    &input,
                    output.as_deref(),
                    page,
                    pos.as_deref(),
                    rect.as_deref(),
                    invisible,
                    reason,
                    location,
                    !no_lta,
                    tsa,
                    slot,
                    pkcs11.as_deref(),
                    certs_dir.as_deref(),
                )
                .await
            }
            Commands::Verify { input, certs_dir } => cmd_verify(&input, certs_dir.as_deref()),
            Commands::Extract { input, output_dir } => cmd_extract(&input, output_dir.as_deref()),
        }
    })
}

fn cmd_certs(pkcs11: Option<&str>) -> Result<()> {
    let lib_path = resolve_pkcs11_path(pkcs11)?;
    println!("Drivers PKCS#11: {}", lib_path.display());

    let certs = list_card_certificates(&lib_path)?;
    if certs.is_empty() {
        println!("No se encontraron certificados. Verifique que su tarjeta esté insertada.");
        return Ok(());
    }

    for cert in certs {
        let role = if cert.is_signing_cert {
            "FIRMA (signing)"
        } else {
            "AUTENTICACION"
        };
        println!("\n[Slot {}] Token: {}", cert.slot_index, cert.token_label);
        println!("  Role:    {role}");
        println!("  Subject: {}", cert.subject);
        println!("  Issuer:  {}", cert.issuer);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_sign(
    input: &Path,
    output: Option<&Path>,
    page: u32,
    pos_str: Option<&str>,
    rect_str: Option<&str>,
    invisible: bool,
    reason: Option<String>,
    location: String,
    enable_lta: bool,
    tsa_url: String,
    slot: Option<usize>,
    pkcs11: Option<&str>,
    certs_dir: Option<&Path>,
) -> Result<()> {
    let file_bytes = std::fs::read(input)
        .with_context(|| format!("No se pudo leer el archivo: {}", input.display()))?;
    let kind = DocumentKind::from_path(input);
    let file_name = input
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("documento")
        .to_string();

    let output_path = match output {
        Some(p) => p.to_path_buf(),
        None => default_output_path(input),
    };

    let has_reason = reason.as_deref().is_some_and(|r| !r.trim().is_empty());
    let rect = if invisible {
        None
    } else if let Some(r) = rect_str {
        Some(parse_rect(r)?)
    } else if let Some(p) = pos_str {
        let (x, y) = parse_pos(p)?;
        Some(stamp_rect_at(x, y, has_reason))
    } else {
        Some(stamp_rect_at(50.0, 50.0, has_reason))
    };

    let lib_path = resolve_pkcs11_path(pkcs11)?;
    let ca_pool = load_ca_pool(certs_dir);

    let certs = list_card_certificates(&lib_path)?;
    let signing_cert = certs
        .iter()
        .find(|c| c.is_signing_cert && slot.map_or(true, |s| c.slot_index == s))
        .context("No se encontró un certificado (FIRMA) en la tarjeta conectada")?;

    println!("Certificado: {}", signing_cert.subject);
    println!("Emisor:      {}", signing_cert.issuer);
    let extra_chain = resolve_issuer_chain(&signing_cert.cert_der, &ca_pool);
    println!("Cadena CA:   {} certificado(s) cargados", extra_chain.len());

    let pin = Zeroizing::new(
        rpassword::prompt_password("Ingrese su PIN de Firma Digital: ")
            .context("No se pudo leer el PIN")?,
    );

    println!("Firmando ({})...", kind.format_label());
    let signer = Pkcs11CardSigner::open(&lib_path, pin, slot, extra_chain)?;

    let signed_bytes = match kind {
        DocumentKind::Pdf => {
            let req = SignPdfRequest {
                page,
                rect,
                signer_name: signer.signer_cn().to_string(),
                reason,
                location: Some(location),
                tsa_url,
                enable_lta,
                ca_pool,
            };
            sign_pdf_one_step(&file_bytes, &signer, &req).await?
        }
        DocumentKind::Xml => {
            let opts = XadesSignOptions {
                reason,
                location: Some(location),
                tsa_url,
                enable_lta,
                ca_pool,
                ..Default::default()
            };
            sign_xml_enveloped(&file_bytes, &signer, &opts).await?
        }
        DocumentKind::Odf => {
            let opts = XadesSignOptions {
                reason,
                location: Some(location),
                tsa_url,
                enable_lta,
                ca_pool,
                ..Default::default()
            };
            sign_odf(&file_bytes, &signer, &opts).await?
        }
        DocumentKind::Docx | DocumentKind::Ooxml => {
            let opts = XadesSignOptions {
                reason: reason.clone(),
                location: Some(location),
                tsa_url,
                enable_lta,
                ca_pool,
                ..Default::default()
            };
            let docx_visual = if kind == DocumentKind::Docx && !invisible {
                if let Some(p) = pos_str {
                    let (x, y) = parse_pos(p)?;
                    Some(DocxVisualSignature {
                        x_pt: x,
                        y_pt: y,
                        anchor_paragraph_index: 0,
                        signer_name: signer.signer_cn().to_string(),
                        reason,
                        custom_png_bytes: None,
                        width_pt: None,
                        height_pt: None,
                    })
                } else {
                    None
                }
            } else {
                None
            };
            sign_ooxml(&file_bytes, &signer, &opts, docx_visual.as_ref()).await?
        }
        DocumentKind::Asice | DocumentKind::Generic => {
            let opts = XadesSignOptions {
                reason,
                location: Some(location),
                tsa_url,
                enable_lta,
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
            .await?
        }
    };

    std::fs::write(&output_path, &signed_bytes)
        .with_context(|| format!("No se pudo guardar el archivo firmado: {}", output_path.display()))?;

    println!(
        "Firmado correctamente: {} ({} bytes -> {} bytes)",
        output_path.display(),
        file_bytes.len(),
        signed_bytes.len()
    );
    Ok(())
}

fn cmd_verify(input: &Path, certs_dir: Option<&Path>) -> Result<()> {
    let bytes = std::fs::read(input)
        .with_context(|| format!("No se pudo leer el archivo: {}", input.display()))?;
    let ca_pool = load_ca_pool(certs_dir);
    let kind = DocumentKind::from_path(input);

    println!("Archivo: {} ({})", input.display(), kind.format_label());

    if kind == DocumentKind::Pdf {
        let report = verify_pdf(&bytes, &ca_pool)?;
        println!("Firmas encontradas: {}", report.signatures.len());

        for (i, sig) in report.signatures.iter().enumerate() {
            println!("\n--- Firma #{} ({}) ---", i + 1, sig.field_name);
            println!("  Tipo:         {:?}", sig.signature_type);
            if let Some(ref name) = sig.signer_name {
                println!("  Firmante:     {name}");
            }
            if let Some(ref time) = sig.signing_time {
                println!("  Fecha:        {time}");
            }
            println!("  Estado:       {:?}", sig.status);
            println!("  Nivel PAdES:  {:?}", sig.pades_level);
            println!("  Integridad:   {} (issues: {:?})", sig.integrity_ok, sig.integrity_issues);
            println!("  Digest Match: {}", sig.digest_matches);
            println!("  Crypto Valid: {:?}", sig.cryptographic_validity);
            println!("  Cert Valid:   {:?}", sig.certificate_validity);
            println!("  Chain Trust:  {} (anchor: {:?})", sig.chain_trusted, sig.trust_anchor);
            println!("  Chain Certs:  {}", sig.chain_certs_der.len());
            println!("  Modified:     {}", sig.modifications_after_signing);
        }
        return Ok(());
    }

    let sigs = match kind {
        DocumentKind::Xml => verify_xml_enveloped(&bytes, &ca_pool)?,
        DocumentKind::Odf => verify_odf(&bytes, &ca_pool)?,
        DocumentKind::Docx | DocumentKind::Ooxml => verify_ooxml(&bytes, &ca_pool)?,
        DocumentKind::Asice => verify_asice(&bytes, &ca_pool)?,
        DocumentKind::Generic => Vec::new(),
        DocumentKind::Pdf => unreachable!(),
    };

    println!("Firmas encontradas: {}", sigs.len());
    for (i, sig) in sigs.iter().enumerate() {
        println!("\n--- Firma #{} ({}) ---", i + 1, sig.signature_id);
        if let Some(ref name) = sig.signer_name {
            println!("  Firmante:     {name}");
        }
        if let Some(ref id) = sig.signer_id {
            println!("  ID:           {id}");
        }
        if let Some(ref time) = sig.signing_time {
            println!("  Fecha:        {time}");
        }
        println!("  Nivel XAdES:  {}", sig.level);
        println!("  Integridad:   {}", sig.integrity_ok);
        println!("  Cert Vigente: {}", sig.cert_valid);
        println!("  Chain Trust:  {} (anchor: {:?})", sig.chain_trusted, sig.trust_anchor);
        println!("  Estampa TSA:  {}", sig.timestamp_ok);
        println!("  Válida:       {}", sig.is_valid_overall);
    }
    Ok(())
}

fn cmd_extract(input: &Path, output_dir: Option<&Path>) -> Result<()> {
    let bytes = std::fs::read(input)
        .with_context(|| format!("No se pudo leer el contenedor ASiC-E: {}", input.display()))?;
    let payloads = list_asice_payloads(&bytes)?;
    if payloads.is_empty() {
        bail!("No se encontraron archivos internos en {}", input.display());
    }
    let dest_dir = match output_dir {
        Some(d) => d.to_path_buf(),
        None => input
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf(),
    };
    std::fs::create_dir_all(&dest_dir)?;
    for entry in payloads {
        let data = extract_asice_entry(&bytes, &entry)?;
        let file_name = Path::new(&entry)
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("archivo_extraido"));
        let out_path = dest_dir.join(file_name);
        std::fs::write(&out_path, &data)
            .with_context(|| format!("No se pudo escribir {}", out_path.display()))?;
        println!("Extraído: {} ({} bytes)", out_path.display(), data.len());
    }
    Ok(())
}

pub fn load_ca_pool(custom_dir: Option<&Path>) -> Vec<(String, Vec<u8>)> {
    if let Some(dir) = custom_dir {
        return load_local_ca_certs(dir);
    }
    #[cfg(target_os = "windows")]
    {
        return load_local_ca_certs(Path::new(firma_core::bccr::DEFAULT_BCCR_CERTS_DIR));
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

pub fn default_output_path(input: &Path) -> PathBuf {
    let kind = DocumentKind::from_path(input);
    if !kind.is_native_extension() {
        let orig_name = input
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("documento");
        return input.with_file_name(format!("{orig_name}.asice"));
    }
    let ext = input
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("pdf");
    let stem = input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("documento");
    if stem.ends_with("_firmado") {
        let mut n = 2u32;
        loop {
            let candidate = input.with_file_name(format!("{stem}_{n}.{ext}"));
            if !candidate.exists() {
                return candidate;
            }
            n += 1;
        }
    }
    input.with_file_name(format!("{stem}_firmado.{ext}"))
}

fn parse_pos(s: &str) -> Result<(f32, f32)> {
    let parts: Vec<f32> = s
        .split(',')
        .map(|p| p.trim().parse::<f32>())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("Formato inválido para --pos; esperado x,y (ej. 50,115)")?;
    if parts.len() != 2 {
        bail!("--pos requiere exactamente 2 números separados por coma: x,y");
    }
    Ok((parts[0], parts[1]))
}

fn parse_rect(s: &str) -> Result<[f32; 4]> {
    let parts: Vec<f32> = s
        .split(',')
        .map(|p| p.trim().parse::<f32>())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("Formato inválido para --rect; esperado llx,lly,urx,ury")?;
    if parts.len() != 4 {
        bail!("--rect requiere exactamente 4 números separados por coma: llx,lly,urx,ury");
    }
    Ok([parts[0], parts[1], parts[2], parts[3]])
}
