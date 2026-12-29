<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="site/logo-light.svg">
    <img alt="Firmador Digital CR" src="site/logo-light.svg" width="56" valign="middle">
  </picture>
</p>

# Firmador Digital CR (`firmador-digital-cr`)

> **Descargar `.exe` standalone para Windows (v0.3.3):** [**release/firmador-digital-cr-v0.3.3.exe**](https://github.com/Endo/firmador-digital-cr/raw/main/release/firmador-digital-cr-v0.3.3.exe) · [GitHub Releases](https://github.com/Endo/firmador-digital-cr/releases/latest/download/firmador-digital-cr-v0.3.3.exe) · [Sitio de descarga (`firmador.andy42.com`)](https://firmador.andy42.com)
> *(~19.4 MB · ejecutable dual: App de Escritorio + CLI · sin Adobe, sin Java y sin Visual Studio runtime)*
> **SHA-256:** `aec34d1a981fe36e7f15845e3d9cf7b9482f59a6f2c72d3b3210bb1855d69f32` ([`SHA256SUMS.txt`](release/SHA256SUMS.txt))

Herramienta **open source** (licencia dual **MIT / Apache-2.0**), rápida y libre de adware para firmar documentos PDF en **un solo paso** bajo el estándar **PAdES-B-LTA** usando la **Firma Digital de Costa Rica (BCCR / SINPE)**, escrita en **Rust** + **Tauri 2**.

A diferencia de Adobe Acrobat Reader —que exige importar archivos `.acrobatsecuritysettings` y hacer un proceso manual de dos pasos (*Firmar digitalmente* + *Marca de hora*)—, `firmador-digital-cr` firma el PDF, agrega uno o varios sellos visuales compactos, solicita el estampado de tiempo al BCCR, incrusta las cadenas de certificados y datos de revocación tanto del firmante como de la TSA, y sella el documento en **un único ingreso de PIN**.

---

## Dos modos en un solo ejecutable

1. **App de escritorio (doble clic):**
   - Abra `firmador-digital-cr.exe` directamente (o arrastre un PDF encima del ejecutable).
   - Verificación en cadena de requisitos (`Drivers` → `Lector USB` → `Conexión BCCR`).
   - Visor PDF multipágina con barra de navegación unificada (`P1–PN`) y marcadores de firmas.
   - Coloque **una o múltiples firmas** en cualquier página con 1 clic, muévalas arrastrando, elimínelas con `Delete`/`Backspace` o elija firma **Oculta**.
   - Selector editable de **Razón** con las 6 opciones oficiales de GAUDI.
   - Modal integrado **"Validar firmas"** estilo GAUDI que verifica integridad, vigencia, cadena BCCR y fecha oficial.

2. **Modo CLI (terminal / scripts):**
   - El mismo ejecutable `firmador-digital-cr.exe` detecta los subcomandos `certs`, `sign` y `verify` y se ejecuta en consola sin abrir ventana gráfica.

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

### 2. Firmar un PDF en un solo paso (`sign`)
Firma un PDF usando su certificado `(FIRMA)` de Costa Rica, coloca un sello visual monocromático compacto, obtiene las marcas de tiempo del BCCR/SINPE y los datos de revocación (CRL/OCSP), y genera un archivo **PAdES-B-LTA**. Solicita el PIN de forma segura en consola (oculto y sin reintentos automáticos para evitar el bloqueo de 3 intentos de la tarjeta).

```powershell
firmador-digital-cr.exe sign <INPUT> [OPTIONS]
```

| Argumento | Valor por defecto | Descripción |
| :--- | :--- | :--- |
| `<INPUT>` | *(obligatorio)* | Ruta al archivo PDF de entrada. |
| `-o, --output <PATH>` | `<input>_firmado.pdf` | Ruta de salida del PDF firmado. |
| `--page <N>` | `1` | Número de página (iniciando en 1) donde se coloca la firma visible. |
| `--pos <X,Y>` | `50,50` | Posición inferior izquierda en puntos PDF para colocación en 1 clic con tamaño compacto fijo (`185×34 pt`, o `185×42 pt` si se incluye `--reason`). |
| `--rect <LLX,LLY,URX,URY>` | *(sobrescribe `--pos`)* | Rectángulo exacto de la firma visible en puntos PDF desde la esquina inferior izquierda (ej. `50,95,235,137`). |
| `--invisible` | `false` | Aplica una firma digital oculta (sin sello gráfico). |
| `--reason <TEXT>` | *(ninguno)* | Razón opcional (`Razón`) mostrada en el sello visual y en los metadatos de la firma PDF (máx. 80 caracteres). |
| `--location <TEXT>` | `Costa Rica` | Ubicación registrada en los metadatos de la firma PDF. |
| `--no-lta` | `false` | Omite el LTV (`/DSS`) y las marcas de tiempo de la TSA (genera solo PAdES-B-B, útil para pruebas offline). |
| `--tsa <URL>` | `http://tsa.sinpe.fi.cr/tsahttp/` | URL personalizada del servidor RFC 3161 TSA. |
| `--slot <INDEX>` | `0` (primer slot activo) | Índice del slot del lector (base 0) si hay varios lectores conectados. |
| `--pkcs11 <PATH>` | Detección automática | Ruta personalizada a la librería PKCS#11. |
| `--certs-dir <DIR>` | `C:\Firma Digital\certificados` | Carpeta local con los certificados de las CA del BCCR/MICITT (`.crt`/`.cer`). |

#### Ejemplos
```powershell
# Firma PAdES-B-LTA en un solo paso (genera documento_firmado.pdf)
firmador-digital-cr.exe sign documento.pdf

# Colocar sello compacto en (50, 95) de la página 1 con razón
firmador-digital-cr.exe sign contrato.pdf --page 1 --pos 50,95 --reason "Estoy aprobando este documento"

# Firma oculta hacia una ruta de salida específica
firmador-digital-cr.exe sign informe.pdf -o informe_oficial.pdf --invisible
```

---

### 3. Verificar firmas en un PDF (`verify`)
Inspecciona todas las firmas contenidas en un PDF, verificando la integridad del `ByteRange`, la validez criptográfica del CMS, el nivel PAdES y la cadena de confianza contra la raíz nacional (`CA RAIZ NACIONAL - COSTA RICA v2`).

```powershell
firmador-digital-cr.exe verify <INPUT> [OPTIONS]
```

| Argumento | Valor por defecto | Descripción |
| :--- | :--- | :--- |
| `<INPUT>` | *(obligatorio)* | Ruta al archivo PDF firmado. |
| `--certs-dir <DIR>` | `C:\Firma Digital\certificados` | Carpeta local con los certificados de las CA del BCCR/MICITT (`.crt`/`.cer`). |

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

- [x] `firma-core` + CLI (PAdES-B-LTA en un paso, validado 100% en verde en GAUDI, sello vectorial monocromático compacto)
- [x] App de escritorio dual (`firmador-digital-cr.exe` con Tauri 2, múltiples firmas, razones oficiales GAUDI y modal de validación)
- [x] Sitio estático de descarga (`site/index.html` → `firmador.andy42.com`)
- [ ] Bridge headless para webapps y SDK en TypeScript
- [ ] App para iOS (CryptoTokenKit / GAUDI Móvil)
