# firmador-digital-cr (`firmador-cr`)

> **Download Standalone Windows `.exe` (v0.1.0):** [**release/firmador-cr.exe**](https://github.com/Endo/firmador-digital-cr/raw/main/release/firmador-cr.exe) · [GitHub Releases](https://github.com/Endo/firmador-digital-cr/releases/latest/download/firmador-cr.exe)
> *(~10.6 MB · standalone native binary · zero Adobe, Java, or Visual Studio runtime required)*

An **open-source** (dual-licensed under **MIT / Apache-2.0**), fast, adware-free **one-step PAdES-B-LTA** PDF signer for **Costa Rica's Firma Digital (BCCR / SINPE)** written in Rust.

Unlike Adobe Acrobat Reader—which requires importing `.acrobatsecuritysettings` and performing a two-step workflow (*Firmar digitalmente* + *Marca de hora*)—`firmador-cr` signs, timestamps, embeds full certificate & revocation chains for both the signer and the TSA, and seals the document in **one command and one PIN prompt**.

---

## Commands & Arguments

### 1. List Connected Cards & Certificates (`certs`)
Detects your smart card reader and lists certificates on the inserted card, identifying the `(FIRMA)` signing certificate vs. `(AUTENTICACION)`.

```powershell
firmador-cr.exe certs [OPTIONS]
```

| Argument | Default | Description |
| :--- | :--- | :--- |
| `--pkcs11 <PATH>` | Auto-detected (`idoPKCS.dll` / `asepkcs.dll`) | Custom path to a PKCS#11 middleware library. |

---

### 2. Sign a PDF in One Step (`sign`)
Signs a PDF with your Costa Rica `(FIRMA)` certificate, embeds an ultra-compact monochrome visual stamp, fetches BCCR/SINPE timestamps and revocation data (CRLs/OCSP), and writes a **PAdES-B-LTA** PDF. Prompts securely for your PIN (never echoed, never auto-retried to protect against the 3-strike card lockout).

```powershell
firmador-cr.exe sign <INPUT> [OPTIONS]
```

| Argument | Default | Description |
| :--- | :--- | :--- |
| `<INPUT>` | *(required)* | Path to the input PDF file. |
| `-o, --output <PATH>` | `<input>_firmado.pdf` | Output path for the signed PDF. |
| `--page <N>` | `1` | 1-based page number where the visible signature stamp is placed. |
| `--pos <X,Y>` | `50,50` | 1-click bottom-left position in PDF points (uses fixed compact dimensions: `185×34 pt`, or `185×42 pt` with `--reason`). |
| `--rect <LLX,LLY,URX,URY>` | *(overrides `--pos`)* | Explicit signature rectangle in PDF points from bottom-left (e.g., `50,95,235,137`). |
| `--invisible` | `false` | Create an invisible digital signature (no visual stamp). |
| `--reason <TEXT>` | *(none)* | Optional reason (`Motivo`) shown in the stamp and PDF signature metadata. |
| `--location <TEXT>` | `Costa Rica` | Location recorded in PDF signature metadata. |
| `--no-lta` | `false` | Skip LTV (`/DSS`) and BCCR TSA timestamps (produces PAdES-B-B only, for offline testing). |
| `--tsa <URL>` | `http://tsa.sinpe.fi.cr/tsahttp/` | Custom RFC 3161 Time Stamp Authority URL. |
| `--slot <INDEX>` | `0` (first active slot) | 0-based smart card slot index if multiple readers are connected. |
| `--pkcs11 <PATH>` | Auto-detected | Custom path to a PKCS#11 library. |
| `--certs-dir <DIR>` | `C:\Firma Digital\certificados` | Directory containing BCCR/MICITT CA certificates (`.crt`/`.cer`). |

#### Examples
```powershell
# Basic one-step PAdES-B-LTA signature (outputs document_firmado.pdf)
firmador-cr.exe sign document.pdf

# Place compact stamp at (50, 95) on page 1 with a reason
firmador-cr.exe sign contract.pdf --page 1 --pos 50,95 --reason "Aprobado"

# Invisible signature to a custom output file
firmador-cr.exe sign report.pdf -o signed_report.pdf --invisible
```

---

### 3. Verify Signatures (`verify`)
Inspects all signatures in a PDF, checking ByteRange integrity, CMS cryptographic validity, PAdES level, and trust against the local BCCR root (`CA RAIZ NACIONAL - COSTA RICA v2`).

```powershell
firmador-cr.exe verify <INPUT> [OPTIONS]
```

| Argument | Default | Description |
| :--- | :--- | :--- |
| `<INPUT>` | *(required)* | Path to the signed PDF file. |
| `--certs-dir <DIR>` | `C:\Firma Digital\certificados` | Directory containing BCCR/MICITT CA certificates. |

---

## Validation & Compliance

Signed PDFs are built to comply with Costa Rica's **Ley N° 8454** and MICITT's **Política de Formatos Oficiales de los Documentos Electrónicos Firmados Digitalmente**, and pass **all green checkmarks** in **Agente GAUDI** and **Central Directo**:

- **Profile:** **ETSI PAdES-BASELINE-LTA** (`/SubFilter /ETSI.CAdES.detached` + `/Type /DocTimeStamp` `/SubFilter /ETSI.RFC3161`).
- **Digest & Signature:** SHA-256 + RSA PKCS#1 v1.5 (private key never leaves the smart card chip).
- **Certificate Selection:** Automatically selects the `nonRepudiation` (`(FIRMA)`) certificate and resolves the exact BCCR issuing CA generation via `AKI == SKI` matching.
- **Official Timestamping (B-T & B-LTA):** Queries BCCR's official SINPE RFC 3161 TSA (`http://tsa.sinpe.fi.cr/tsahttp/`) for both the inner CMS signature timestamp (`id-aa-signatureTimeStampToken`) and the outer PDF Document Timestamp.
- **Long-Term Validation (B-LT):** Embeds certificates, CRLs/OCSP responses, and `/VRI` entries inside the PDF `/DSS` dictionary for **both** the signer certificate chain **and** the TSA certificate chain (`TSA SINPE v4` → `CA POLITICA SELLADO DE TIEMPO` → `CA RAIZ NACIONAL`).
- **Multi-Signature Safe:** Uses PDF incremental updates only so prior signatures remain valid.

---

## Dependencies

### Runtime (End Users)
- **Costa Rica Firma Digital Middleware** (official BCCR/Idopte installer, e.g., `sfd_Windows_rev26_12.exe`), which provides:
  - Smart card PKCS#11 library (`C:\Program Files\Smart Card Middleware\bin\idoPKCS.dll` or `asepkcs.dll`)
  - Local BCCR/MICITT CA certificates (`C:\Firma Digital\certificados\`)
- **Internet access** to reach BCCR's SINPE TSA (`http://tsa.sinpe.fi.cr/tsahttp/`) and CRL endpoints (`http://www.firmadigital.go.cr/repositorio/...`) when creating PAdES-B-LTA signatures.
- **Not required:** No Adobe Acrobat, no Java/JRE, and no Visual Studio C++ Redistributable (the Windows `.exe` is statically linked with `+crt-static`).

### Build from Source (Developers)
- **Rust** (`stable-x86_64-pc-windows-msvc`, edition 2024)
- **Windows:** Visual Studio Build Tools 2022 (Desktop development with C++ + Windows 10/11 SDK)
- Build command:
  ```powershell
  cargo build --release
  ```

---

## Tech Stack

| Layer | Crate / Technology | Role |
| :--- | :--- | :--- |
| **Language** | **Rust** (Workspace: `firma-core` + `firma-cli`) | Memory-safe, fast, single-binary native execution |
| **PDF Signing & PAdES** | [`underskrift`](https://crates.io/crates/underskrift) + [`tsp-ltv`](https://crates.io/crates/tsp-ltv) | PAdES-B-B → B-LTA, incremental PDF updates, RFC 3161 TSA, OCSP/CRL, DSS/VRI, verification |
| **Smart Card Interface** | [`cryptoki`](https://crates.io/crates/cryptoki) | Safe Rust PKCS#11 wrapper for `idoPKCS.dll` / `asepkcs.dll` |
| **Cryptography & ASN.1** | `x509-cert`, `cms`, `der`, `sha2`, `const-oid`, `zeroize` | Pure-Rust X.509/CMS/DER parsing, `AKI == SKI` chain matching, PIN memory zeroization |
| **PDF Manipulation** | [`lopdf`](https://crates.io/crates/lopdf) | PDF object serialization & incremental `/DSS` updates |
| **CLI** | `clap`, `rpassword`, `tokio`, `tracing` | Argument parsing, masked PIN prompt, async HTTP for TSA/CRLs |

---

## Open Source & Roadmap

This project is **open source** under the **MIT OR Apache-2.0** license. Contributions and audits are welcome.

- [x] `firma-core` + `firmador-cr` CLI (one-step PAdES-B-LTA, GAUDI all-green validated, compact monochrome vector stamp)
- [ ] Minimalist Desktop UI (Tauri 2 + drag-and-drop PDF + 1-click stamp placement)
- [ ] Headless Webapp Bridge & TypeScript SDK
- [ ] iOS App (CryptoTokenKit / GAUDI Móvil)
