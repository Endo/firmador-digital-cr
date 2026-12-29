use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use firma_core::bccr::{load_local_ca_certs, resolve_issuer_chain, BCCR_TSA_URL};
use firma_core::card::{list_card_certificates, resolve_pkcs11_path, Pkcs11CardSigner};
use firma_core::pdf::{sign_pdf_one_step, stamp_rect_at, verify_pdf, SignPdfRequest};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "firmador-digital-cr",
    version,
    about = "Firmador PDF PAdES-B-LTA en un solo paso para Firma Digital de Costa Rica (BCCR/SINPE)"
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
    /// Firma digitalmente un PDF en un solo paso (PAdES-B-LTA + estampa BCCR)
    Sign {
        /// Ruta del PDF de entrada
        input: PathBuf,
        /// Ruta del PDF de salida (por defecto <entrada>_firmado.pdf)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Número de página (base 1) para la firma visible
        #[arg(long, default_value_t = 1)]
        page: u32,
        /// Posición del sello x,y en puntos PDF desde la esquina inferior izquierda
        #[arg(long)]
        pos: Option<String>,
        /// Rectángulo personalizado llx,lly,urx,ury en puntos PDF (reemplaza --pos)
        #[arg(long)]
        rect: Option<String>,
        /// Crea una firma criptográfica oculta (sin sello visual)
        #[arg(long)]
        invisible: bool,
        /// Razón opcional de la firma
        #[arg(long)]
        reason: Option<String>,
        /// Ubicación opcional
        #[arg(long, default_value = "Costa Rica")]
        location: String,
        /// Omite LTV/DSS y estampa BCCR (solo PAdES-B-B para pruebas sin conexión)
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
    /// Inspecciona y verifica las firmas contenidas en un PDF
    Verify {
        /// Ruta del PDF firmado
        input: PathBuf,
        /// Carpeta opcional con certificados CA del BCCR
        #[arg(long)]
        certs_dir: Option<PathBuf>,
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
    let pdf_bytes = std::fs::read(input)
        .with_context(|| format!("No se pudo leer el PDF: {}", input.display()))?;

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

    println!(
        "Firmando PDF ({})...",
        if enable_lta { "PAdES-B-LTA" } else { "PAdES-B-B" }
    );
    let signer = Pkcs11CardSigner::open(&lib_path, pin, slot, extra_chain)?;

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

    let signed_pdf = sign_pdf_one_step(&pdf_bytes, &signer, &req).await?;
    std::fs::write(&output_path, &signed_pdf)
        .with_context(|| format!("No se pudo guardar el PDF firmado: {}", output_path.display()))?;

    println!(
        "Firmado correctamente: {} ({} bytes -> {} bytes)",
        output_path.display(),
        pdf_bytes.len(),
        signed_pdf.len()
    );
    Ok(())
}

fn cmd_verify(input: &Path, certs_dir: Option<&Path>) -> Result<()> {
    let pdf_bytes = std::fs::read(input)
        .with_context(|| format!("No se pudo leer el PDF: {}", input.display()))?;
    let ca_pool = load_ca_pool(certs_dir);

    let report = verify_pdf(&pdf_bytes, &ca_pool)?;
    println!("Archivo: {}", input.display());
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
    let stem = input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("documento");
    if stem.ends_with("_firmado") {
        let mut n = 2u32;
        loop {
            let candidate = input.with_file_name(format!("{stem}_{n}.pdf"));
            if !candidate.exists() {
                return candidate;
            }
            n += 1;
        }
    }
    input.with_file_name(format!("{stem}_firmado.pdf"))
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
