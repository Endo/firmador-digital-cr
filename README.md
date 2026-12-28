# firmador-digital-cr

One-step **PAdES-B-LTA** PDF signer for **Costa Rica Firma Digital (BCCR / SINPE)** written in Rust—no Adobe Acrobat, no Java Swing.

## Workspace Layout

- `crates/firma-core` — Reusable Rust library (PKCS#11 smart card access, BCCR trust chain, one-step PAdES-B-LTA + SINPE TSA timestamping, clean 2-column visual signature stamp, PDF verification).
- `crates/firma-cli` — Command-line app (`firmador-cr`).

## Usage

```bash
# 1. List connected smart card readers & certificates
firmador-cr certs

# 2. Sign a PDF in one step (PAdES-B-LTA + BCCR SINPE timestamp)
firmador-cr sign document.pdf --page 1 --rect 50,50,290,110 --reason "Aprobado"

# 3. Verify signatures in a PDF
firmador-cr verify document_firmado.pdf
```

## Roadmap

- [x] `firma-core` + `firma-cli` (one-step PAdES-B-LTA)
- [ ] Desktop UI (Tauri 2 + drag-and-drop visual signature placement)
- [ ] Headless Webapp Bridge / TypeScript SDK
- [ ] iOS App (CryptoTokenKit APDU / GAUDI Móvil)
