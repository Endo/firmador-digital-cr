<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="site/logo-light.svg">
    <img alt="Firmador Digital CR" src="site/logo-light.svg" width="56" valign="middle">
  </picture>
</p>

# Firmador Digital CR (`firmador-digital-cr`)

> **Descargar `.exe` standalone para Windows (v1.0.0):** [**release/firmador-digital-cr-v1.0.0.exe**](https://github.com/Endo/firmador-digital-cr/raw/main/release/firmador-digital-cr-v1.0.0.exe) · [GitHub Releases](https://github.com/Endo/firmador-digital-cr/releases/latest/download/firmador-digital-cr-v1.0.0.exe) · [Sitio de descarga (`firmador.andy42.com`)](https://firmador.andy42.com)
> *(~21.1 MB · ejecutable dual: App de Escritorio + CLI · sin Adobe, sin Java y sin Visual Studio runtime)*
> **SHA-256:** `51e2ecc9705334ee22dcbd415dddb498f7cd4a45fc46dc52b561bdc44ba3a00a` ([`SHA256SUMS.txt`](release/SHA256SUMS.txt))

Herramienta **open source** (licencia dual **MIT / Apache-2.0**), rápida y libre de adware para firmar **cualquier tipo de documento** en **un solo paso** usando la **Firma Digital de Costa Rica (BCCR / SINPE)**, escrita en **Rust** + **Tauri 2**.

### Formatos soportados

| Formato | Estándar generado | Compatibilidad |
| :--- | :--- | :--- |
| **`.pdf`** | **PAdES-B-LTA** nativo (sello visual flotante o firma oculta, multifirma) | Agente GAUDI (4/4), Adobe Acrobat, Central Directo |
| **`.docx`** | **OOXML XAdES-X-L** nativo (sello visual flotante sin mover texto o co-firma oculta) | Microsoft Word (válida + sello visible), Agente GAUDI (4/4) |
| **`.xlsx`, `.pptx`** | **OOXML XAdES-X-L** nativo (multifirma) | Microsoft Office, Agente GAUDI (4/4) |
| **`.odt`, `.ods`, `.odp`** | **ODF XAdES-B-LTA** nativo (`META-INF/documentsignatures.xml`, multifirma) | LibreOffice, Agente GAUDI, Firmador Libre |
| **`.xml`** | **XAdES-B-LTA** envolvente (+ autodetección **XAdES-EPES** para comprobantes de Hacienda) | Firmador Libre, validadores XMLDSig / XAdES |
| **`.doc`, imágenes, `.mp4`, `.zip` y cualquier otro archivo** | Contenedor oficial **ETSI ASiC-E (`.asice`)** + extracción en 1 clic | Firmador Libre, validadores ETSI ASiC-E |

---

## Dos modos en un solo ejecutable

1. **App de escritorio (doble clic):**
   - Abra `firmador-digital-cr.exe` directamente o arrastre cualquier archivo encima de la ventana.
   - Verificación en cadena y monitoreo automático de requisitos (`Drivers` → `Lector USB` → `Conexión BCCR`) con lectura oficial del certificado (titular, cédula, vigencia y detalles en popover `ⓘ`).
   - Visor nativo multipágina para **PDF** y **Word (`.docx`)** con zoom (`Ctrl + rueda`) y sellos visuales flotantes que no alteran el texto ni el diseño.
   - Alerta inteligente si intenta insertar un nuevo sello visual sobre un `.docx` ya firmado (mientras que presionar **Firmar documento** directamente aplica una co-firma oculta que preserva intactas las firmas anteriores).
   - Extracción en 1 clic (**Extraer archivo**) para contenedores `.asice`.
   - Modal integrado **"Validar firmas"** estilo GAUDI que verifica integridad, vigencia, cadena BCCR (y llaves ATV de Hacienda) y estampa de tiempo oficial.

2. **Modo CLI (terminal / scripts):**
   - El mismo ejecutable `firmador-digital-cr.exe` detecta los subcomandos `certs`, `sign`, `verify` y `extract` y se ejecuta en consola sin abrir ventana gráfica.

---

## Comandos y argumentos (CLI)

### 1. Listar tarjetas y certificados conectados (`certs`)
Detecta el lector de tarjetas inteligentes y lista los certificados disponibles en la tarjeta insertada, diferenciando el certificado de `(FIRMA)` del de `(AUTENTICACION)`.

```powershell
firmador-digital-cr.exe certs [OPTIONS]
```

| Argumento | Valor por defecto | Descripción |
| :--- | :--- | :--- |
| `--pkcs11 <PATH>` | Detección automática (`idoPKCS.dll` / `asepkcs.dll`) | Ruta personalizada a la librería PKCS#11 de los drivers. |

---

### 2. Firmar cualquier archivo en un solo paso (`sign`)
Firma cualquier documento usando su certificado `(FIRMA)` de Costa Rica según su formato (PAdES-B-LTA para PDF, OOXML XAdES-X-L para Word/Excel/PowerPoint, ODF XAdES-B-LTA para LibreOffice, XAdES-B-LTA/EPES para XML, y ASiC-E `.asice` para cualquier otro archivo). Solicita el PIN de forma segura en consola (oculto y sin reintentos automáticos para evitar el bloqueo de 3 intentos de la tarjeta).

```powershell
firmador-digital-cr.exe sign <INPUT> [OPTIONS]
```

| Argumento | Valor por defecto | Descripción |
| :--- | :--- | :--- |
| `<INPUT>` | *(obligatorio)* | Ruta al archivo de entrada (`.pdf`, `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.xml`, `.asice` o cualquier otro archivo). |
| `-o, --output <PATH>` | `<input>_firmado.<ext>` o `<archivo>.asice` | Ruta de salida del documento firmado. |
| `--page <N>` | `1` | Número de página (iniciando en 1) para firma visible en PDF. |
| `--pos <X,Y>` | `50,50` (PDF) / oculta (Word) | Posición en puntos (`X,Y`): en PDF desde abajo-izquierda; en Word (`.docx`) agrega un sello flotante desde arriba-izquierda sin mover el texto. |
| `--rect <LLX,LLY,URX,URY>` | *(sobrescribe `--pos`)* | Rectángulo exacto de la firma visible en PDF (en puntos desde abajo-izquierda). |
| `--invisible` | `false` | Aplica firma criptográfica oculta (preserva firmas previas en PDF y Word). |
| `--reason <TEXT>` | *(ninguno)* | Razón opcional (`Razón`) mostrada en el sello visual y metadatos (máx. 80 caracteres). |
| `--location <TEXT>` | `Costa Rica` | Ubicación registrada en los metadatos de la firma. |
| `--no-lta` | `false` | Omite LTV y estampa BCCR (solo nivel básico B-B para pruebas offline). |
| `--tsa <URL>` | `http://tsa.sinpe.fi.cr/tsahttp/` | URL personalizada del servidor RFC 3161 TSA. |
| `--slot <INDEX>` | `0` (primer slot activo) | Índice del slot del lector (base 0) si hay varios lectores conectados. |
| `--pkcs11 <PATH>` | Detección automática | Ruta personalizada a la librería PKCS#11. |
| `--certs-dir <DIR>` | `C:\Firma Digital\certificados` | Carpeta local con los certificados de las CA del BCCR/MICITT (`.crt`/`.cer`). |

#### Ejemplos
```powershell
# PDF con sello compacto en (50, 95) de la página 1 y razón
firmador-digital-cr.exe sign contrato.pdf --page 1 --pos 50,95 --reason "Estoy aprobando este documento"

# Word (.docx) con firma nativa oculta (preserva firmas anteriores)
firmador-digital-cr.exe sign acta.docx

# Word (.docx) con sello visual flotante en (80, 420) pt
firmador-digital-cr.exe sign acta.docx --pos 80,420 --reason "Aprobado"

# XML nativo (autodetecta comprobantes de Hacienda XAdES-EPES)
firmador-digital-cr.exe sign documento.xml

# Cualquier otro archivo (.doc, imagen, video, etc.) -> contenedor oficial .asice
firmador-digital-cr.exe sign evidencia.png
```

---

### 3. Verificar firmas (`verify`)
Inspecciona y verifica criptográficamente todas las firmas contenidas en un archivo (`.pdf`, `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.xml` o `.asice`) contra la jerarquía nacional (`CA RAIZ NACIONAL - COSTA RICA v2`).

```powershell
firmador-digital-cr.exe verify <INPUT> [OPTIONS]
```

---

### 4. Extraer archivo original de un `.asice` (`extract`)
Extrae los archivos originales intactos contenidos dentro de un contenedor firmado `.asice`.

```powershell
firmador-digital-cr.exe extract <INPUT.asice> [-o <CARPETA_DESTINO>]
```

---

## Validación y estándares

Los PDFs generados cumplen con la **Ley N.° 8454** y la **Política de Formatos Oficiales de los Documentos Electrónicos Firmados Digitalmente** del MICITT, y aprueban **todos los checks en verde** en el **Agente GAUDI** y **Central Directo**:

- **Perfil:** **ETSI PAdES-BASELINE-LTA** (`/SubFilter /ETSI.CAdES.detached` + `/Type /DocTimeStamp` `/SubFilter /ETSI.RFC3161`).
- **Hash y firma:** SHA-256 + RSA PKCS#1 v1.5 (la llave privada nunca sale del chip de la tarjeta inteligente).
- **Selección de certificado:** Selecciona automáticamente el certificado con `KeyUsage: nonRepudiation` (`(FIRMA)`) y resuelve la generación exacta de la CA emisora del BCCR comparando `AKI == SKI`.
- **Estampado de tiempo oficial (B-T y B-LTA):** Consulta la TSA oficial del SINPE/BCCR (`http://tsa.sinpe.fi.cr/tsahttp/`) vía RFC 3161 tanto para el timestamp interno del CMS (`id-aa-signatureTimeStampToken`) como para el `DocTimeStamp` final del PDF.
- **Validación a largo plazo (B-LT / LTV):** Incrusta en el diccionario `/DSS` y `/VRI` del PDF los certificados, CRLs y respuestas OCSP tanto de la cadena del firmante como de la cadena de la TSA (`TSA SINPE v4` → `CA POLITICA SELLADO DE TIEMPO` → `CA RAIZ NACIONAL`).
- **Compatible con múltiples firmas:** Usa únicamente incremental updates de PDF, preservando intactas las firmas anteriores.

---

## Dependencias

### En tiempo de ejecución (usuarios finales)
- **Drivers oficiales de Firma Digital de Costa Rica** (instalador del BCCR/Idopte, p. ej. `sfd_Windows_rev26_12.exe`), que proveen:
  - Librería PKCS#11 (`C:\Program Files\Smart Card Middleware\bin\idoPKCS.dll` o `asepkcs.dll`)
  - Certificados locales de la jerarquía BCCR/MICITT (`C:\Firma Digital\certificados\`)
- **Conexión a internet** para consultar la TSA del SINPE (`http://tsa.sinpe.fi.cr/tsahttp/`) y las CRLs del repositorio oficial (`http://www.firmadigital.go.cr/repositorio/...`) al generar firmas PAdES-B-LTA.
- **No requiere:** Adobe Acrobat, Java/JRE ni Visual Studio C++ Redistributable (el `.exe` de Windows se compila con `+crt-static` y usa el WebView2 nativo de Windows 10/11).

### Para compilar desde el código fuente (desarrolladores)

#### 1. Requisitos previos (Windows)
1. **Rust** (`stable-x86_64-pc-windows-msvc`, edition 2024):
   ```powershell
   winget install Rustlang.Rustup
   rustup default stable-x86_64-pc-windows-msvc
   ```
2. **Node.js 20+** (para compilar el frontend en `ui/`).
3. **Visual Studio Build Tools 2022** (*Desktop development with C++* + Windows 10/11 SDK — solo necesario en tiempo de compilación, no en las PCs destino):
   ```powershell
   winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
   ```

#### 2. Clonar y compilar
```powershell
git clone https://github.com/Endo/firmador-digital-cr.git
cd firmador-digital-cr

# 1. Compilar la interfaz web (empaquetada dentro del .exe)
cd ui
npm install
npm run build
cd ..

# 2. Compilar el ejecutable dual (Desktop GUI + CLI con +crt-static)
cargo build --release -p firma-app
```

El ejecutable standalone quedará en:
```text
target\release\firmador-digital-cr.exe
```

#### 3. Verificar compilación local
```powershell
.\target\release\firmador-digital-cr.exe --help
.\target\release\firmador-digital-cr.exe certs
```

---

## Tech Stack

| Capa | Crate / Tecnología | Rol |
| :--- | :--- | :--- |
| **Lenguaje** | **Rust** (`firma-core` + `firma-app` + `firma-cli`) | Ejecutable nativo rápido, seguro en memoria y sin dependencias externas |
| **App de Escritorio** | **Tauri 2** + **Vite** + **Tailwind CSS v4** + **`pdf.js`** | Interfaz nativa sobre WebView2 con CSP estricto y `isEvalSupported: false` |
| **Firma PDF y PAdES** | [`underskrift`](https://crates.io/crates/underskrift) + [`tsp-ltv`](https://crates.io/crates/tsp-ltv) | PAdES-B-B → B-LTA, incremental updates, RFC 3161 TSA, OCSP/CRL, DSS/VRI y verificación |
| **Smart Card** | [`cryptoki`](https://crates.io/crates/cryptoki) | Wrapper seguro de PKCS#11 en Rust para `idoPKCS.dll` / `asepkcs.dll` |
| **Criptografía y ASN.1** | `x509-cert`, `cms`, `der`, `sha2`, `const-oid`, `zeroize` | Parseo X.509/CMS/DER en Rust puro, resolución de cadena `AKI == SKI` y limpieza segura del PIN en memoria |
| **Manipulación PDF** | [`lopdf`](https://crates.io/crates/lopdf) | Serialización de objetos PDF e incremental updates del `/DSS` |
| **CLI** | `clap`, `rpassword`, `tokio`, `tracing` | Parseo de argumentos, lectura segura de PIN y cliente HTTP async para TSA/CRLs |

---

## Autor, Licencia y Roadmap

- **Autor:** Alberto Mesen Blanco ([@Endo](https://github.com/Endo))
- **Licencia:** Este proyecto es **open source** y cuenta con licencia dual bajo [**MIT**](LICENSE-MIT) **OR** [**Apache-2.0**](LICENSE-APACHE), a su elección. Contribuciones, auditorías e issues son bienvenidos.
- **Code Signing:** Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org). Ver [`CODE_SIGNING.md`](CODE_SIGNING.md).

- [x] `v1.0.0` — Firmador universal nativo (PDF PAdES-B-LTA, Word `.docx` con sellos flotantes 3× Retina + OOXML XAdES-X-L validado en Word y GAUDI, Excel/PowerPoint, ODF, XML/Hacienda EPES y ASiC-E con extracción en 1 clic)
- [x] Sitio estático de descarga (`site/index.html` → `firmador.andy42.com`)
- [ ] Bridge headless para webapps y SDK en TypeScript
- [ ] App para iOS (CryptoTokenKit / GAUDI Móvil)
