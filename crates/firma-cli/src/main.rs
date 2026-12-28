use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use firma_core::bccr::{load_local_ca_certs, resolve_issuer_chain, BCCR_TSA_URL};
use firma_core::card::{list_card_certificates, resolve_pkcs11_path, Pkcs11CardSigner};
use firma_core::pdf::{sign_pdf_one_step, stamp_rect_at, verify_pdf, SignPdfRequest};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "firmador-cr",
    version,
    about = "One-step PAdES-B-LTA PDF signer for Costa Rica Firma Digital (BCCR/SINPE)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List connected smart card readers and certificates (highlights the FIRMA cert)
    Certs {
        /// Optional custom path to PKCS#11 library (defaults to Idopte/BCCR middleware)
        #[arg(long)]
        pkcs11: Option<String>,
    },
    /// Digitally sign a PDF in one step (PAdES-B-LTA + BCCR SINPE timestamp)
    Sign {
        /// Input PDF file path
        input: PathBuf,
        /// Output PDF file path (defaults to <input>_firmado.pdf)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Page number (1-based) for visible signature
        #[arg(long, default_value_t = 1)]
        page: u32,
        /// 1-click stamp position `x,y` (PDF points from bottom-left; uses fixed compact size)
        #[arg(long)]
        pos: Option<String>,
        /// Custom visible signature rectangle: llx,lly,urx,ury in PDF points (overrides --pos)
        #[arg(long)]
        rect: Option<String>,
        /// Create an invisible signature (no visual stamp)
        #[arg(long)]
        invisible: bool,
        /// Optional signing reason
        #[arg(long)]
        reason: Option<String>,
        /// Optional signing location
        #[arg(long, default_value = "Costa Rica")]
        location: String,
        /// Skip LTV/DSS + BCCR TSA timestamp (produces PAdES-B-B only, for offline testing)
        #[arg(long)]
        no_lta: bool,
        /// Custom TSA URL (defaults to BCCR SINPE TSA)
        #[arg(long, default_value = BCCR_TSA_URL)]
        tsa: String,
        /// Smart card slot index (0-based) if multiple readers are connected
        #[arg(long)]
        slot: Option<usize>,
        /// Optional custom path to PKCS#11 library
        #[arg(long)]
        pkcs11: Option<String>,
        /// Optional directory containing BCCR CA certificates
        #[arg(long)]
        certs_dir: Option<PathBuf>,
    },
    /// Inspect and verify signatures in a PDF
    Verify {
        /// Signed PDF file path
        input: PathBuf,
        /// Optional directory containing BCCR CA certificates
        #[arg(long)]
        certs_dir: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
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
}

fn cmd_certs(pkcs11: Option<&str>) -> Result<()> {
    let lib_path = resolve_pkcs11_path(pkcs11)?;
    println!("PKCS#11 middleware: {}", lib_path.display());

    let certs = list_card_certificates(&lib_path)?;
    if certs.is_empty() {
        println!("No certificates found. Make sure your Firma Digital card is inserted.");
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
        .with_context(|| format!("Failed to read input PDF: {}", input.display()))?;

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

    // Pre-inspect card certs to find the issuer chain before asking for PIN
    let certs = list_card_certificates(&lib_path)?;
    let signing_cert = certs
        .iter()
        .find(|c| c.is_signing_cert && slot.map_or(true, |s| c.slot_index == s))
        .context("No Costa Rica (FIRMA) signing certificate found on inserted card")?;

    println!("Certificate: {}", signing_cert.subject);
    println!("Issuer:      {}", signing_cert.issuer);
    let extra_chain = resolve_issuer_chain(&signing_cert.cert_der, &ca_pool);
    println!("CA chain:    {} intermediate/root cert(s) loaded", extra_chain.len());

    // Prompt securely for PIN (never echoed, never retried)
    let pin = Zeroizing::new(
        rpassword::prompt_password("Enter Firma Digital PIN: ")
            .context("Failed to read PIN")?,
    );

    println!("Signing PDF (one-step {})...", if enable_lta { "PAdES-B-LTA" } else { "PAdES-B-B" });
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
        .with_context(|| format!("Failed to write signed PDF: {}", output_path.display()))?;

    println!(
        "Signed successfully: {} ({} bytes -> {} bytes)",
        output_path.display(),
        pdf_bytes.len(),
        signed_pdf.len()
    );
    Ok(())
}

fn cmd_verify(input: &Path, certs_dir: Option<&Path>) -> Result<()> {
    let pdf_bytes = std::fs::read(input)
        .with_context(|| format!("Failed to read PDF: {}", input.display()))?;
    let ca_pool = load_ca_pool(certs_dir);

    let report = verify_pdf(&pdf_bytes, &ca_pool)?;
    println!("File: {}", input.display());
    println!("Signatures found: {}", report.signatures.len());

    for (i, sig) in report.signatures.iter().enumerate() {
        println!("\n--- Signature #{} ({}) ---", i + 1, sig.field_name);
        println!("  Type:         {:?}", sig.signature_type);
        if let Some(ref name) = sig.signer_name {
            println!("  Signer:       {name}");
        }
        if let Some(ref time) = sig.signing_time {
            println!("  Time:         {time}");
        }
        println!("  Status:       {:?}", sig.status);
        println!("  PAdES Level:  {:?}", sig.pades_level);
        println!("  Integrity OK: {} (issues: {:?})", sig.integrity_ok, sig.integrity_issues);
        println!("  Digest Match: {}", sig.digest_matches);
        println!("  Crypto Valid: {:?}", sig.cryptographic_validity);
        println!("  Cert Valid:   {:?}", sig.certificate_validity);
        println!("  Chain Trust:  {} (anchor: {:?})", sig.chain_trusted, sig.trust_anchor);
        println!("  Chain Certs:  {}", sig.chain_certs_der.len());
        println!("  Modified:     {}", sig.modifications_after_signing);
    }
    Ok(())
}

fn load_ca_pool(custom_dir: Option<&Path>) -> Vec<(String, Vec<u8>)> {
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

fn default_output_path(input: &Path) -> PathBuf {
    let stem = input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("document");
    input.with_file_name(format!("{stem}_firmado.pdf"))
}

fn parse_pos(s: &str) -> Result<(f32, f32)> {
    let parts: Vec<f32> = s
        .split(',')
        .map(|p| p.trim().parse::<f32>())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("Invalid --pos format; expected x,y (e.g. 50,115)")?;
    if parts.len() != 2 {
        bail!("--pos must have exactly 2 comma-separated numbers: x,y");
    }
    Ok((parts[0], parts[1]))
}

fn parse_rect(s: &str) -> Result<[f32; 4]> {
    let parts: Vec<f32> = s
        .split(',')
        .map(|p| p.trim().parse::<f32>())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("Invalid --rect format; expected llx,lly,urx,ury (e.g. 50,50,290,110)")?;
    if parts.len() != 4 {
        bail!("--rect must have exactly 4 comma-separated numbers: llx,lly,urx,ury");
    }
    Ok([parts[0], parts[1], parts[2], parts[3]])
}
