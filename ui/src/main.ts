import "./style.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import * as pdfjsLib from "pdfjs-dist";
import pdfWorkerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

// ---------- Types matching Rust Tauri IPC commands ----------
interface AvailableSigner {
  slot_index: number;
  token_label: string;
  cn: string;
  display_name: string;
  cedula: string | null;
  issuer: string;
}

interface HealthStatus {
  drivers_ok: boolean;
  drivers_path: string | null;
  reader_ok: boolean;
  signers: AvailableSigner[];
  bccr_ok: boolean;
  summary: string;
  ready: boolean;
}

interface ExistingSignature {
  field_name: string;
  signer_name: string | null;
  signer_id: string | null;
  signing_time: string | null;
  status: string;
  pades_level: string;
  integrity_ok: boolean;
  cert_valid: boolean;
  chain_trusted: boolean;
  trust_anchor: string | null;
  timestamp_ok: boolean;
  is_valid_overall: boolean;
}

interface OpenedPdfResponse {
  path: string;
  file_name: string;
  bytes_base64: string;
  existing_signatures: ExistingSignature[];
}

interface StampPlacementInput {
  page: number; // 1-based
  x: number; // PDF points from left
  y: number; // PDF points from bottom
}

interface SignResult {
  output_path: string;
  signatures_applied: number;
}

interface PendingStamp {
  id: number;
  page: number; // 1-based
  // CSS px relative to the rendered page container
  x: number;
  y: number;
}

interface RenderedPageMeta {
  pageNum: number;
  el: HTMLDivElement;
  pdfWidthPt: number;
  pdfHeightPt: number;
  cssWidth: number;
  cssHeight: number;
}

// ---------- Official GAUDI Reasons ----------
const GAUDI_REASONS = [
  "Soy el autor de este documento",
  "He revisado este documento",
  "Estoy aprobando este documento",
  "Certifico la precisión e integridad de este documento",
  "Estoy de acuerdo con las condiciones definidas, estampando mi firma",
  "Estoy de acuerdo con las partes especificadas de este documento",
];

// ---------- State ----------
let health: HealthStatus | null = null;
let activeSlotIndex: number | null = null;
let loadedPdfPath: string | null = null;
let lastSignedPath: string | null = null;
let existingSignatures: ExistingSignature[] = [];
let renderedPages: RenderedPageMeta[] = [];
let pendingStamps: PendingStamp[] = [];
let nextStampId = 1;
let selectedStampId: number | null = null;
let hiddenStamp = false;

// ---------- DOM Elements ----------
const openPdfBtn = document.getElementById("openPdfBtn") as HTMLButtonElement;
const dropzoneBtn = document.getElementById("dropzoneBtn") as HTMLButtonElement;
const loadedDocMeta = document.getElementById("loadedDocMeta") as HTMLDivElement;
const docFileName = document.getElementById("docFileName") as HTMLSpanElement;
const topPageIndicator = document.getElementById("topPageIndicator") as HTMLSpanElement;
const sigCountPill = document.getElementById("sigCountPill") as HTMLButtonElement;
const sigCountText = document.getElementById("sigCountText") as HTMLSpanElement;

const signerPickerWrap = document.getElementById("signerPickerWrap") as HTMLDivElement;
const signerPickerBtn = document.getElementById("signerPickerBtn") as HTMLButtonElement;
const signerAvatar = document.getElementById("signerAvatar") as HTMLSpanElement;
const signerBtnName = document.getElementById("signerBtnName") as HTMLDivElement;
const signerChevron = document.getElementById("signerChevron") as unknown as SVGElement;
const signerMenu = document.getElementById("signerMenu") as HTMLDivElement;
const signerOptions = document.getElementById("signerOptions") as HTMLDivElement;

const overallStatusBadge = document.getElementById("overallStatusBadge") as HTMLSpanElement;
const verticalPrereqSpine = document.getElementById("verticalPrereqSpine") as HTMLDivElement;
const gutterRetryBtn = document.getElementById("gutterRetryBtn") as HTMLButtonElement;
const recoveryCard = document.getElementById("recoveryCard") as HTMLDivElement;
const recoveryTitle = document.getElementById("recoveryTitle") as HTMLDivElement;
const recoveryDesc = document.getElementById("recoveryDesc") as HTMLParagraphElement;
const recoveryRetryBtn = document.getElementById("recoveryRetryBtn") as HTMLButtonElement;

const emptyDropzone = document.getElementById("emptyDropzone") as HTMLDivElement;
const pagesContainer = document.getElementById("pagesContainer") as HTMLDivElement;
const pdfScrollViewport = document.getElementById("pdfScrollViewport") as HTMLDivElement;
const rightDocTrack = document.getElementById("rightDocTrack") as HTMLElement;
const docTrackLine = document.getElementById("docTrackLine") as HTMLDivElement;
const docViewportThumb = document.getElementById("docViewportThumb") as HTMLDivElement;
const docTrackMarkers = document.getElementById("docTrackMarkers") as HTMLDivElement;
const docTrackEndLabel = document.getElementById("docTrackEndLabel") as HTMLDivElement;

const bottomActionBar = document.getElementById("bottomActionBar") as HTMLElement;
const doneBanner = document.getElementById("doneBanner") as HTMLDivElement;
const doneText = document.getElementById("doneText") as HTMLSpanElement;
const validateSigsBtn = document.getElementById("validateSigsBtn") as HTMLButtonElement;
const revealFolderBtn = document.getElementById("revealFolderBtn") as HTMLButtonElement;
const openSignedBtn = document.getElementById("openSignedBtn") as HTMLButtonElement;

const validationModal = document.getElementById("validationModal") as HTMLDivElement;
const validationBackdrop = document.getElementById("validationBackdrop") as HTMLDivElement;
const validationDocName = document.getElementById("validationDocName") as HTMLParagraphElement;
const validationOverallBadge = document.getElementById("validationOverallBadge") as HTMLSpanElement;
const validationModalBody = document.getElementById("validationModalBody") as HTMLDivElement;
const closeValidationBtn = document.getElementById("closeValidationBtn") as HTMLButtonElement;
const closeValidationFooterBtn = document.getElementById("closeValidationFooterBtn") as HTMLButtonElement;

const reasonComboWrap = document.getElementById("reasonComboWrap") as HTMLDivElement;
const reasonField = document.getElementById("reasonField") as HTMLInputElement;
const clearReasonBtn = document.getElementById("clearReasonBtn") as HTMLButtonElement;
const reasonDropBtn = document.getElementById("reasonDropBtn") as HTMLButtonElement;
const reasonMenu = document.getElementById("reasonMenu") as HTMLDivElement;
const reasonOptions = document.getElementById("reasonOptions") as HTMLDivElement;

const toggleHideBtn = document.getElementById("toggleHideBtn") as HTMLButtonElement;
const toggleHideLabel = document.getElementById("toggleHideLabel") as HTMLSpanElement;
const signCta = document.getElementById("signCta") as HTMLButtonElement;
const signCtaLabel = document.getElementById("signCtaLabel") as HTMLSpanElement;

const drawerRoot = document.getElementById("drawerRoot") as HTMLDivElement;
const drawerBackdrop = document.getElementById("drawerBackdrop") as HTMLDivElement;
const drawerPinView = document.getElementById("drawerPinView") as HTMLDivElement;
const drawerProgressView = document.getElementById("drawerProgressView") as HTMLDivElement;
const drawerSigsView = document.getElementById("drawerSigsView") as HTMLDivElement;
const drawerSignerName = document.getElementById("drawerSignerName") as HTMLSpanElement;
const drawerSignerId = document.getElementById("drawerSignerId") as HTMLSpanElement;
const drawerPosSummary = document.getElementById("drawerPosSummary") as HTMLSpanElement;
const drawerPinInput = document.getElementById("drawerPinInput") as HTMLInputElement;
const pinError = document.getElementById("pinError") as HTMLParagraphElement;
const verticalSpine = document.getElementById("verticalSpine") as HTMLDivElement;
const sigListContainer = document.getElementById("sigListContainer") as HTMLDivElement;

// ---------- Helpers ----------
function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m] || m));
}

function sanitizeReason(val: string): string {
  return val.replace(/[^A-Za-z0-9áéíóúüñÁÉÍÓÚÜÑ ,.;:\-/()#%°]/g, "").slice(0, 80);
}

function initialsOf(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "--";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[1][0]).toUpperCase();
}

function getActiveSigner(): AvailableSigner | null {
  if (!health || health.signers.length === 0) return null;
  if (activeSlotIndex !== null) {
    const found = health.signers.find((s) => s.slot_index === activeSlotIndex);
    if (found) return found;
  }
  return health.signers[0];
}

function formatNowCR(): string {
  const now = new Date();
  const cr = new Date(now.getTime() - 6 * 3600 * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${cr.getUTCFullYear()}-${pad(cr.getUTCMonth() + 1)}-${pad(cr.getUTCDate())} ${pad(cr.getUTCHours())}:${pad(cr.getUTCMinutes())} -06:00`;
}

// ---------- Health & Signer UI ----------
async function refreshHealth() {
  try {
    health = await invoke<HealthStatus>("check_health");
    if (health.signers.length > 0 && activeSlotIndex === null) {
      activeSlotIndex = health.signers[0].slot_index;
    }
    renderHealthUI();
    renderSignerUI();
    renderPendingStamps();
  } catch (err) {
    console.error("Health check failed:", err);
  }
}

function renderHealthUI() {
  if (!health) return;
  overallStatusBadge.className = health.ready
    ? "text-[11px] font-semibold text-emerald-400"
    : "text-[11px] font-semibold text-amber-400";
  overallStatusBadge.textContent = health.summary;

  const cardDetail = health.signers.length === 0
    ? "Sin tarjeta"
    : health.signers.length === 1
      ? "1 tarjeta"
      : `${health.signers.length} tarjetas`;

  const items = [
    { ok: health.drivers_ok, label: "Drivers", detail: health.drivers_ok ? "Instalados" : "No instalados" },
    { ok: health.reader_ok, label: "Lector USB", detail: cardDetail },
    { ok: health.bccr_ok, label: "Conexión BCCR", detail: health.bccr_ok ? "En línea" : "Sin conexión" },
  ];

  verticalPrereqSpine.innerHTML = items
    .map((it, i) => {
      const isLast = i === items.length - 1;
      const dot = it.ok ? "bg-emerald-400" : "bg-amber-400 pulse-soft";
      return `
        <div class="relative flex items-start gap-3">
          <div class="relative flex flex-col items-center shrink-0 w-3 pt-[3px]">
            <span class="w-2.5 h-2.5 rounded-full ${dot} relative z-10"></span>
            ${!isLast ? `<span class="w-[1.5px] h-7 bg-white/15 -mb-3"></span>` : ""}
          </div>
          <div class="min-w-0 leading-tight">
            <div class="text-xs font-semibold text-slate-100">${it.label}</div>
            <div class="text-[11px] text-slate-400 mt-0.5">${it.detail}</div>
          </div>
        </div>`;
    })
    .join("");

  gutterRetryBtn.classList.toggle("hidden", health.ready);

  if (!health.ready) {
    if (!health.drivers_ok) {
      recoveryTitle.textContent = "Drivers de Firma Digital no encontrados";
      recoveryDesc.textContent = "Instale los drivers oficiales del BCCR (soportefirmadigital.com) y vuelva a verificar.";
    } else if (!health.reader_ok) {
      recoveryTitle.textContent = "Tarjeta Firma Digital no detectada";
      recoveryDesc.textContent = "Conecte el lector USB e inserte su tarjeta para habilitar la firma.";
    } else {
      recoveryTitle.textContent = "Sin conexión con el BCCR";
      recoveryDesc.textContent = "No se pudo obtener la hora oficial del Banco Central. Verifique su conexión a internet.";
    }
    recoveryCard.classList.remove("hidden");
  } else {
    recoveryCard.classList.add("hidden");
  }
  updateSignButtonState();
}

function renderSignerUI() {
  const cur = getActiveSigner();
  const signers = health?.signers ?? [];
  const multiple = signers.length > 1;

  if (!cur) {
    signerAvatar.textContent = "--";
    signerBtnName.textContent = "Sin tarjeta";
    signerChevron.classList.add("hidden");
    signerPickerBtn.disabled = true;
    signerPickerBtn.classList.remove("cursor-pointer");
    signerPickerBtn.classList.add("cursor-default");
    return;
  }

  signerAvatar.textContent = initialsOf(cur.display_name);
  signerBtnName.textContent = cur.display_name;
  signerChevron.classList.toggle("hidden", !multiple);
  signerPickerBtn.disabled = !multiple;
  signerPickerBtn.classList.toggle("cursor-pointer", multiple);
  signerPickerBtn.classList.toggle("cursor-default", !multiple);

  if (multiple) {
    const ordered = [cur, ...signers.filter((s) => s.slot_index !== cur.slot_index)];
    signerOptions.innerHTML = ordered
      .map((s) => {
        const isCur = s.slot_index === cur.slot_index;
        return `
          <button data-slot="${s.slot_index}" class="signer-opt focus-ring w-full text-left px-3 py-2.5 rounded-[10px] flex items-center justify-between gap-2 transition cursor-pointer ${isCur ? "border-l-[3px]" : "hover:bg-slate-100"}" style="${isCur ? "background: var(--navy-soft); border-left-color: var(--navy);" : ""}">
            <div class="min-w-0">
              <div class="text-xs font-semibold truncate text-slate-900">${escapeHtml(s.display_name)}</div>
              <div class="text-[11px] font-mono text-slate-500 truncate">${escapeHtml(s.cedula ?? s.token_label)}</div>
            </div>
            ${isCur ? `<span class="shrink-0 text-[10px] font-semibold px-2 py-0.5 rounded-full text-white" style="background: var(--navy);">✓ Actual</span>` : ""}
          </button>`;
      })
      .join("");

    signerOptions.querySelectorAll<HTMLButtonElement>(".signer-opt").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeSlotIndex = Number(btn.dataset.slot);
        signerMenu.classList.add("hidden");
        renderSignerUI();
        renderPendingStamps();
      });
    });
  }
}

// ---------- PDF Loading & Rendering via pdf.js ----------
async function openPdfDialog() {
  const opened = await invoke<OpenedPdfResponse | null>("pick_and_open_pdf");
  if (opened) {
    await loadOpenedPdf(opened);
  }
}

async function openPdfByPath(path: string) {
  const opened = await invoke<OpenedPdfResponse>("open_pdf_path", { path });
  await loadOpenedPdf(opened);
}

async function loadOpenedPdf(opened: OpenedPdfResponse) {
  loadedPdfPath = opened.path;
  existingSignatures = opened.existing_signatures;
  pendingStamps = [];
  selectedStampId = null;
  doneBanner.classList.add("hidden");

  // Update header metadata
  docFileName.textContent = opened.file_name;
  loadedDocMeta.classList.remove("hidden");
  emptyDropzone.classList.add("hidden");
  pagesContainer.classList.remove("hidden");
  bottomActionBar.classList.remove("hidden");
  rightDocTrack.classList.remove("invisible");

  updateExistingSigPill();

  // Decode base64 bytes for pdf.js
  const binary = atob(opened.bytes_base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);

  const pdfDoc = await pdfjsLib.getDocument({
    data: bytes,
    isEvalSupported: false, // Security: disable PDF JavaScript eval
  }).promise;

  pagesContainer.innerHTML = "";
  renderedPages = [];
  const totalPages = pdfDoc.numPages;
  topPageIndicator.textContent = `Pág 1 / ${totalPages}`;
  docTrackEndLabel.textContent = `P${totalPages}`;

  const dpr = Math.min(window.devicePixelRatio || 1, 2);

  for (let pageNum = 1; pageNum <= totalPages; pageNum++) {
    const page = await pdfDoc.getPage(pageNum);
    const unscaledVp = page.getViewport({ scale: 1.0 });
    const targetCssWidth = Math.min(620, Math.max(360, pdfScrollViewport.clientWidth - 80));
    const scale = targetCssWidth / unscaledVp.width;
    const viewport = page.getViewport({ scale });

    const wrapper = document.createElement("div");
    wrapper.className = "w-full max-w-[620px] space-y-2";
    wrapper.innerHTML = `
      <div class="flex items-center justify-between text-xs text-slate-400 px-1">
        <span class="font-mono font-medium text-slate-200">Página ${pageNum}</span>
        <span>Clic para agregar firma</span>
      </div>`;

    const pageEl = document.createElement("div");
    pageEl.dataset.page = String(pageNum);
    pageEl.className = "pdf-page relative bg-white rounded-[4px] paper-sheet cursor-crosshair select-none overflow-hidden mx-auto";
    pageEl.style.width = `${Math.round(viewport.width)}px`;
    pageEl.style.height = `${Math.round(viewport.height)}px`;

    const canvas = document.createElement("canvas");
    canvas.width = Math.round(viewport.width * dpr);
    canvas.height = Math.round(viewport.height * dpr);
    canvas.style.width = `${Math.round(viewport.width)}px`;
    canvas.style.height = `${Math.round(viewport.height)}px`;
    canvas.className = "block pointer-events-none";

    const ctx = canvas.getContext("2d")!;
    ctx.scale(dpr, dpr);
    await page.render({ canvasContext: ctx, viewport }).promise;

    const ghost = document.createElement("div");
    ghost.className = "page-ghost hidden absolute pointer-events-none opacity-55 border border-dashed rounded-[2px]";
    ghost.style.width = `${Math.round(185 * scale)}px`;
    ghost.style.height = `${Math.round(34 * scale)}px`;
    ghost.style.borderColor = "var(--navy)";
    ghost.style.background = "var(--navy-soft)";

    pageEl.appendChild(canvas);
    pageEl.appendChild(ghost);
    wrapper.appendChild(pageEl);
    pagesContainer.appendChild(wrapper);

    const meta: RenderedPageMeta = {
      pageNum,
      el: pageEl,
      pdfWidthPt: unscaledVp.width,
      pdfHeightPt: unscaledVp.height,
      cssWidth: viewport.width,
      cssHeight: viewport.height,
    };
    renderedPages.push(meta);

    // Mouse hover ghost + 1-click add stamp
    const stampCssW = 185 * scale;
    const stampCssH = 38 * scale;

    pageEl.addEventListener("mousemove", (e) => {
      if (hiddenStamp || (e.target as HTMLElement).closest(".pending-stamp-node")) {
        ghost.classList.add("hidden");
        return;
      }
      const r = pageEl.getBoundingClientRect();
      const gx = Math.max(8, Math.min(r.width - stampCssW - 8, e.clientX - r.left - stampCssW / 2));
      const gy = Math.max(8, Math.min(r.height - stampCssH - 8, e.clientY - r.top - stampCssH / 2));
      ghost.style.left = `${gx}px`;
      ghost.style.top = `${gy}px`;
      ghost.classList.remove("hidden");
    });

    pageEl.addEventListener("mouseleave", () => ghost.classList.add("hidden"));

    pageEl.addEventListener("click", (e) => {
      if (hiddenStamp || (e.target as HTMLElement).closest(".pending-stamp-node")) return;
      const r = pageEl.getBoundingClientRect();
      const x = Math.max(8, Math.min(r.width - stampCssW - 8, e.clientX - r.left - stampCssW / 2));
      const y = Math.max(8, Math.min(r.height - stampCssH - 8, e.clientY - r.top - stampCssH / 2));
      const id = nextStampId++;
      pendingStamps.push({ id, page: pageNum, x: Math.round(x), y: Math.round(y) });
      selectedStampId = id;
      renderPendingStamps();
    });
  }

  updateViewportTrack();
  renderPendingStamps();
}

function updateExistingSigPill() {
  if (existingSignatures.length > 0) {
    sigCountPill.classList.remove("hidden");
    sigCountText.textContent =
      existingSignatures.length === 1
        ? "1 firma previa"
        : `${existingSignatures.length} firmas previas`;
  } else {
    sigCountPill.classList.add("hidden");
  }
}

// ---------- Pending Stamps (Single-Select Emerald Dotted Box + Drag + Delete) ----------
function renderPendingStamps() {
  document.querySelectorAll(".pending-stamp-node").forEach((n) => n.remove());
  const signer = getActiveSigner();
  const cn = signer?.cn ?? "FIRMA DIGITAL";
  const reason = sanitizeReason(reasonField.value);
  const dateStr = formatNowCR();

  if (!hiddenStamp) {
    pendingStamps.forEach((st, idx) => {
      const pageMeta = renderedPages.find((p) => p.pageNum === st.page);
      if (!pageMeta) return;

      const scale = pageMeta.cssWidth / pageMeta.pdfWidthPt;
      const stampW = Math.round(185 * scale);
      const stampH = Math.round((reason ? 42 : 34) * scale);
      const isSelected = st.id === selectedStampId;

      const el = document.createElement("div");
      el.className = "pending-stamp-node absolute group cursor-grab active:cursor-grabbing z-10 outline-none";
      el.tabIndex = 0;
      el.style.left = `${st.x}px`;
      el.style.top = `${st.y}px`;
      el.innerHTML = `
        <div class="relative p-1.5 -m-1.5 rounded-[3px] ${isSelected ? "border border-dotted border-emerald-600" : "border border-transparent hover:border-dotted hover:border-emerald-600/50"} transition-colors">
          <div style="width:${stampW}px; min-height:${stampH}px;" class="inline-flex items-center gap-2 border border-neutral-300 rounded-[2px] bg-neutral-50/95 px-2 py-1 shadow-sm overflow-hidden">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#111827" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="shrink-0">
              <rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>
            </svg>
            <div class="leading-tight text-left min-w-0">
              <div class="text-[8.5px] font-bold text-neutral-950 truncate">${escapeHtml(cn)}</div>
              <div class="text-[6.8px] text-neutral-600 tabular-nums truncate">Firmado digitalmente · ${dateStr}</div>
              ${reason ? `<div class="text-[6.5px] text-neutral-500 truncate mt-0.5">Razón: ${escapeHtml(reason)}</div>` : ""}
            </div>
          </div>
          <span class="absolute -top-2 -left-2 w-4 h-4 rounded-full text-[9px] font-bold text-white flex items-center justify-center shadow" style="background: var(--navy);">${idx + 1}</span>
          <button data-del="${st.id}" title="Eliminar esta firma (Supr)" class="delete-stamp-btn absolute -top-2 -right-2 w-5 h-5 rounded-full bg-neutral-900 hover:bg-red-600 text-white text-[10px] font-bold flex items-center justify-center shadow cursor-pointer transition">✕</button>
        </div>`;

      const delBtn = el.querySelector<HTMLButtonElement>(".delete-stamp-btn")!;
      delBtn.addEventListener("mousedown", (e) => e.stopPropagation());
      delBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        pendingStamps = pendingStamps.filter((p) => p.id !== st.id);
        if (selectedStampId === st.id) selectedStampId = null;
        renderPendingStamps();
      });

      el.addEventListener("mousedown", (e) => {
        if ((e.target as HTMLElement).closest(".delete-stamp-btn")) return;
        e.stopPropagation();
        e.preventDefault();
        el.focus({ preventScroll: true });

        if (selectedStampId !== st.id) {
          selectedStampId = st.id;
          document.querySelectorAll(".pending-stamp-node > div").forEach((box) => {
            box.className = "relative p-1.5 -m-1.5 rounded-[3px] border border-transparent hover:border-dotted hover:border-emerald-600/50 transition-colors";
          });
          (el.firstElementChild as HTMLElement).className =
            "relative p-1.5 -m-1.5 rounded-[3px] border border-dotted border-emerald-600 transition-colors";
        }

        const pageRect = pageMeta.el.getBoundingClientRect();
        const elRect = el.getBoundingClientRect();
        const offsetX = e.clientX - elRect.left;
        const offsetY = e.clientY - elRect.top;
        const maxW = pageRect.width - elRect.width - 8;
        const maxH = pageRect.height - elRect.height - 8;

        const onMove = (ev: MouseEvent) => {
          st.x = Math.round(Math.max(8, Math.min(maxW, ev.clientX - pageRect.left - offsetX)));
          st.y = Math.round(Math.max(8, Math.min(maxH, ev.clientY - pageRect.top - offsetY)));
          el.style.left = `${st.x}px`;
          el.style.top = `${st.y}px`;
          renderDocTrackMarkers();
        };
        const onUp = () => {
          window.removeEventListener("mousemove", onMove);
          window.removeEventListener("mouseup", onUp);
        };
        window.addEventListener("mousemove", onMove);
        window.addEventListener("mouseup", onUp);
      });

      el.addEventListener("click", (e) => e.stopPropagation());
      pageMeta.el.appendChild(el);
    });
  }

  updateSignButtonState();
  renderDocTrackMarkers();
}

function updateSignButtonState() {
  const ready = Boolean(health?.ready);
  const hasDoc = Boolean(loadedPdfPath);
  const count = pendingStamps.length;

  if (hiddenStamp) {
    signCtaLabel.textContent = "Firmar documento";
    signCta.disabled = !ready || !hasDoc;
  } else {
    signCtaLabel.textContent = count > 0 ? `Firmar documento (${count})` : "Ubique una firma";
    signCta.disabled = !ready || !hasDoc || count === 0;
  }
  signCta.classList.toggle("opacity-40", signCta.disabled);
  signCta.classList.toggle("cursor-not-allowed", signCta.disabled);
}

// ---------- Unified Right Scrollbar + Signature Track ----------
function updateViewportTrack() {
  if (renderedPages.length === 0) return;
  const mid = pdfScrollViewport.scrollTop + pdfScrollViewport.clientHeight * 0.4;
  let current = 1;
  for (const p of renderedPages) {
    if (mid >= p.el.offsetTop) current = p.pageNum;
  }
  topPageIndicator.textContent = `Pág ${current} / ${renderedPages.length}`;

  const maxScroll = Math.max(1, pdfScrollViewport.scrollHeight - pdfScrollViewport.clientHeight);
  const ratio = Math.min(1, Math.max(0, pdfScrollViewport.scrollTop / maxScroll));
  const thumbH = Math.max(14, Math.min(60, (pdfScrollViewport.clientHeight / Math.max(1, pdfScrollViewport.scrollHeight)) * 100));
  docViewportThumb.style.height = `${thumbH}%`;
  docViewportThumb.style.top = `${ratio * (100 - thumbH)}%`;
}

function renderDocTrackMarkers() {
  const totalPages = Math.max(1, renderedPages.length);
  const markers: Array<{ pct: number; page: number; kind: "committed" | "pending"; tooltip: string }> = [];

  if (!hiddenStamp) {
    pendingStamps.forEach((st, i) => {
      const pm = renderedPages.find((p) => p.pageNum === st.page);
      const pageH = pm?.cssHeight || 760;
      const relY = Math.min(0.95, Math.max(0.05, st.y / pageH));
      const pct = ((st.page - 1 + relY) / totalPages) * 100;
      markers.push({
        pct,
        page: st.page,
        kind: "pending",
        tooltip: `Su firma #${i + 1} en página ${st.page} (pendiente)`,
      });
    });
  }

  docTrackMarkers.innerHTML = markers
    .map((m) => {
      const style = `top: ${m.pct.toFixed(1)}%; background: #161e2c; border-color: #ffffff;`;
      return `
        <button data-jump="${m.page}" style="${style}" class="jump-marker group focus-ring absolute left-1/2 -translate-x-1/2 -translate-y-1/2 w-3.5 h-3.5 rounded-full border-2 shadow hover:scale-125 transition cursor-pointer z-10" aria-label="${escapeHtml(m.tooltip)}">
          <span class="pointer-events-none opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100 transition-opacity absolute right-6 top-1/2 -translate-y-1/2 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-900 text-[11px] font-medium whitespace-nowrap shadow-lg">
            ${escapeHtml(m.tooltip)}
          </span>
        </button>`;
    })
    .join("");

  docTrackMarkers.querySelectorAll<HTMLButtonElement>(".jump-marker").forEach((b) => {
    b.addEventListener("click", () => {
      const target = renderedPages.find((p) => p.pageNum === Number(b.dataset.jump));
      if (target) target.el.scrollIntoView({ behavior: "smooth", block: "center" });
    });
  });
}

// Scrubbing on the right document track
let scrubbing = false;
function scrubToClientY(clientY: number) {
  const r = docTrackLine.getBoundingClientRect();
  const ratio = Math.min(1, Math.max(0, (clientY - r.top) / r.height));
  const maxScroll = Math.max(0, pdfScrollViewport.scrollHeight - pdfScrollViewport.clientHeight);
  pdfScrollViewport.scrollTop = ratio * maxScroll;
}
docTrackLine.addEventListener("mousedown", (e) => {
  if ((e.target as HTMLElement).closest("button")) return;
  scrubbing = true;
  scrubToClientY(e.clientY);
});
window.addEventListener("mousemove", (e) => { if (scrubbing) scrubToClientY(e.clientY); });
window.addEventListener("mouseup", () => { scrubbing = false; });
pdfScrollViewport.addEventListener("scroll", updateViewportTrack);

// ---------- Editable GAUDI Razón Combobox ----------
function renderReasonOptions() {
  const cur = reasonField.value.trim();
  reasonOptions.innerHTML = GAUDI_REASONS.map((r) => {
    const active = r === cur;
    return `<button type="button" data-reason="${escapeHtml(r)}" class="reason-opt focus-ring w-full text-left px-2.5 py-2 rounded-[8px] text-xs transition cursor-pointer flex items-center justify-between gap-2 ${active ? "border-l-[3px] font-semibold" : "hover:bg-slate-100"}" style="${active ? "background: var(--navy-soft); border-left-color: var(--navy);" : ""}">
      <span class="truncate">${escapeHtml(r)}</span>
      ${active ? '<span class="text-[10px] font-semibold shrink-0">✓</span>' : ""}
    </button>`;
  }).join("");

  reasonOptions.querySelectorAll<HTMLButtonElement>(".reason-opt").forEach((btn) => {
    btn.addEventListener("click", () => {
      reasonField.value = btn.dataset.reason ?? "";
      clearReasonBtn.classList.remove("hidden");
      reasonMenu.classList.add("hidden");
      renderPendingStamps();
    });
  });
}

reasonDropBtn.addEventListener("click", () => {
  renderReasonOptions();
  reasonMenu.classList.toggle("hidden");
});
clearReasonBtn.addEventListener("click", () => {
  reasonField.value = "";
  clearReasonBtn.classList.add("hidden");
  renderPendingStamps();
  reasonField.focus();
});
reasonField.addEventListener("input", () => {
  const clean = sanitizeReason(reasonField.value);
  if (clean !== reasonField.value) reasonField.value = clean;
  clearReasonBtn.classList.toggle("hidden", reasonField.value.length === 0);
  renderPendingStamps();
});

// ---------- Drawer & Real Signing Flow ----------
function showDrawer(view: "pin" | "progress" | "sigs") {
  drawerPinView.classList.toggle("hidden", view !== "pin");
  drawerProgressView.classList.toggle("hidden", view !== "progress");
  drawerSigsView.classList.toggle("hidden", view !== "sigs");
  drawerRoot.classList.add("drawer-open");
}
function closeDrawer() {
  drawerRoot.classList.remove("drawer-open");
}

function openPinDrawer() {
  if (signCta.disabled) return;
  const signer = getActiveSigner();
  if (!signer) return;
  drawerSignerName.textContent = signer.display_name;
  drawerSignerId.textContent = signer.cedula ?? signer.token_label;
  drawerPosSummary.textContent = hiddenStamp
    ? "1 firma oculta"
    : `${pendingStamps.length} ${pendingStamps.length === 1 ? "sello visible" : "sellos visibles"}`;
  drawerPinInput.value = "";
  pinError.classList.add("hidden");
  showDrawer("pin");
  setTimeout(() => drawerPinInput.focus(), 160);
}

function openValidationModal() {
  validationDocName.textContent = docFileName.textContent || "documento.pdf";

  const allValid = existingSignatures.length > 0 && existingSignatures.every((s) => s.is_valid_overall);
  validationOverallBadge.className = allValid
    ? "text-[11px] font-semibold px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-700"
    : "text-[11px] font-semibold px-2.5 py-1 rounded-full bg-amber-500/15 text-amber-700";
  validationOverallBadge.textContent =
    existingSignatures.length === 0
      ? "Sin firmas"
      : allValid
        ? existingSignatures.length === 1
          ? "Firma válida"
          : `${existingSignatures.length} firmas válidas`
        : "Requiere revisión";

  const checkRow = (ok: boolean, label: string, detail: string) => `
    <div class="flex items-start gap-3 py-2 border-b border-slate-100 last:border-b-0">
      <span class="w-5 h-5 rounded-full shrink-0 mt-0.5 flex items-center justify-center text-[11px] font-bold ${
        ok ? "bg-emerald-600 text-white" : "bg-amber-500 text-white"
      }">${ok ? "✓" : "!"}</span>
      <div class="min-w-0 leading-snug">
        <div class="text-xs font-semibold text-slate-900">${label}</div>
        <div class="text-[11px] text-slate-500 mt-0.5">${escapeHtml(detail)}</div>
      </div>
    </div>`;

  if (existingSignatures.length === 0) {
    validationModalBody.innerHTML = `<p class="text-xs text-slate-500 text-center py-6">Este documento no contiene firmas digitales.</p>`;
  } else {
    validationModalBody.innerHTML = existingSignatures
      .map(
        (s, i) => `
      <div class="rounded-[12px] border border-slate-200 bg-white overflow-hidden">
        <div class="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-3">
          <div class="min-w-0">
            <div class="text-xs font-semibold text-slate-900 truncate">Firma #${i + 1} · ${escapeHtml(s.signer_name ?? s.field_name)}</div>
            <div class="text-[11px] font-mono text-slate-500 mt-0.5 truncate">
              ${s.signer_id ? `${escapeHtml(s.signer_id)} · ` : ""}${escapeHtml(s.signing_time ?? "Fecha certificada")}
            </div>
          </div>
          <span class="shrink-0 text-[10px] font-mono font-semibold px-2 py-0.5 rounded-full border ${
            s.is_valid_overall
              ? "bg-emerald-50 border-emerald-200 text-emerald-700"
              : "bg-amber-50 border-amber-200 text-amber-700"
          }">${escapeHtml(s.pades_level)}</span>
        </div>
        <div class="px-4 py-1.5">
          ${checkRow(
            s.integrity_ok,
            "Integridad del documento",
            s.integrity_ok
              ? "El documento no ha sido modificado después de la firma."
              : "Se detectaron alteraciones o problemas de integridad."
          )}
          ${checkRow(
            s.cert_valid,
            "Vigencia del certificado",
            s.cert_valid
              ? "El certificado estaba vigente al momento de firmar."
              : "El certificado se encontraba vencido o no válido."
          )}
          ${checkRow(
            s.chain_trusted,
            "Cadena de confianza (BCCR)",
            s.chain_trusted
              ? `Verificado bajo ${s.trust_anchor ?? "CA Raíz Nacional - Costa Rica"}.`
              : "No se pudo verificar la cadena hasta la CA Raíz Nacional."
          )}
          ${checkRow(
            s.timestamp_ok,
            "Fecha oficial de la firma",
            s.timestamp_ok
              ? "Estampa de tiempo oficial verificada (BCCR / SINPE)."
              : "No incluye estampa de tiempo oficial del BCCR."
          )}
        </div>
      </div>`
      )
      .join("");
  }

  validationModal.classList.remove("hidden");
}

function closeValidationModal() {
  validationModal.classList.add("hidden");
}

function openSignaturesDrawer() {
  openValidationModal();
}

async function submitPin() {
  const pin = drawerPinInput.value.trim();
  if (pin.length < 4) {
    pinError.textContent = "Ingrese al menos 4 dígitos.";
    pinError.classList.remove("hidden");
    drawerPinInput.classList.remove("shake");
    void drawerPinInput.offsetWidth;
    drawerPinInput.classList.add("shake");
    drawerPinInput.focus();
    return;
  }
  const signer = getActiveSigner();
  if (!signer || !loadedPdfPath) return;

  pinError.classList.add("hidden");
  showDrawer("progress");

  const steps = [
    { title: "Firma en tarjeta inteligente", sub: "PKCS#11 · RSA-SHA256" },
    { title: "Estampa de tiempo oficial", sub: "Conexión BCCR (SINPE)" },
    { title: "Datos de revocación (/DSS)", sub: "Cadenas CA y CRLs" },
    { title: "Sello de archivo PAdES-B-LTA", sub: "DocTimeStamp RFC 3161" },
  ];
  const drawSpine = (activeIdx: number) => {
    verticalSpine.innerHTML =
      `<div class="absolute left-[9px] top-2 bottom-2 w-[2px] bg-slate-200"></div>` +
      steps
        .map((st, i) => {
          const done = i < activeIdx;
          const active = i === activeIdx;
          const dotStyle = done
            ? "background:#10b981;color:#fff;border-color:#10b981;"
            : active
              ? "background:var(--navy);color:#fff;border-color:var(--navy);"
              : "background:#fff;color:#64748b;border-color:#cbd5e1;";
          return `<div class="relative flex items-start gap-3">
            <span class="absolute -left-6 w-5 h-5 rounded-full border flex items-center justify-center text-[10px] font-bold ${active ? "pulse-soft" : ""}" style="${dotStyle}">${done ? "✓" : i + 1}</span>
            <div class="${done || active ? "" : "opacity-45"}">
              <div class="text-xs font-semibold text-slate-900">${st.title}</div>
              <div class="text-[11px] font-mono text-slate-500">${st.sub}</div>
            </div></div>`;
        })
        .join("");
  };
  drawSpine(0);

  // Convert CSS stamp coordinates -> PDF bottom-left points
  const cleanReason = sanitizeReason(reasonField.value);
  const stampH = cleanReason ? 42 : 34;
  const placements: StampPlacementInput[] = hiddenStamp
    ? []
    : pendingStamps.map((st) => {
        const pm = renderedPages.find((p) => p.pageNum === st.page)!;
        const scaleX = pm.pdfWidthPt / pm.cssWidth;
        const scaleY = pm.pdfHeightPt / pm.cssHeight;
        const pdfX = Math.max(4, st.x * scaleX);
        const pdfTopY = st.y * scaleY;
        const pdfBottomY = Math.max(4, pm.pdfHeightPt - pdfTopY - stampH);
        return { page: st.page, x: pdfX, y: pdfBottomY };
      });

  // Animate step progression while Rust signs
  let visualStep = 0;
  const timer = window.setInterval(() => {
    if (visualStep < 3) {
      visualStep++;
      drawSpine(visualStep);
    }
  }, 650);

  try {
    const res = await invoke<SignResult>("sign_pdf_document", {
      req: {
        input_path: loadedPdfPath,
        pin,
        slot_index: signer.slot_index,
        reason: cleanReason || null,
        invisible: hiddenStamp,
        placements,
      },
    });
    window.clearInterval(timer);
    drawSpine(4);
    lastSignedPath = res.output_path;

    setTimeout(async () => {
      closeDrawer();
      // Reload the newly signed PDF so user immediately sees their real embedded stamps!
      await openPdfByPath(res.output_path);
      const countTxt = res.signatures_applied === 1 ? "1 firma aplicada" : `${res.signatures_applied} firmas aplicadas`;
      doneText.innerHTML = `<strong>Documento firmado con éxito</strong> · ${countTxt} (${escapeHtml(signer.display_name)})`;
      doneBanner.classList.remove("hidden");
    }, 300);
  } catch (err) {
    window.clearInterval(timer);
    showDrawer("pin");
    pinError.textContent = String(err);
    pinError.classList.remove("hidden");
    drawerPinInput.value = "";
    drawerPinInput.classList.remove("shake");
    void drawerPinInput.offsetWidth;
    drawerPinInput.classList.add("shake");
    drawerPinInput.focus();
  }
}

// ---------- Wire Global Events ----------
openPdfBtn.addEventListener("click", openPdfDialog);
dropzoneBtn.addEventListener("click", openPdfDialog);
gutterRetryBtn.addEventListener("click", refreshHealth);
recoveryRetryBtn.addEventListener("click", refreshHealth);
sigCountPill.addEventListener("click", openSignaturesDrawer);
signCta.addEventListener("click", openPinDrawer);
drawerBackdrop.addEventListener("click", closeDrawer);
document.getElementById("closePinBtn")!.addEventListener("click", closeDrawer);
document.getElementById("cancelPinBtn")!.addEventListener("click", closeDrawer);
document.getElementById("closeSigsBtn")!.addEventListener("click", closeDrawer);
document.getElementById("confirmPinBtn")!.addEventListener("click", submitPin);
drawerPinInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") submitPin();
});

validateSigsBtn.addEventListener("click", openValidationModal);
validationBackdrop.addEventListener("click", closeValidationModal);
closeValidationBtn.addEventListener("click", closeValidationModal);
closeValidationFooterBtn.addEventListener("click", closeValidationModal);
revealFolderBtn.addEventListener("click", () => {
  if (lastSignedPath) invoke("reveal_in_explorer", { path: lastSignedPath });
});
openSignedBtn.addEventListener("click", () => {
  if (lastSignedPath) invoke("open_in_default_viewer", { path: lastSignedPath });
});

toggleHideBtn.addEventListener("click", () => {
  hiddenStamp = !hiddenStamp;
  toggleHideBtn.setAttribute("aria-pressed", String(hiddenStamp));
  toggleHideLabel.textContent = hiddenStamp ? "Oculta" : "Visible";
  toggleHideBtn.style.borderColor = hiddenStamp ? "var(--navy)" : "";
  toggleHideBtn.style.background = hiddenStamp ? "var(--navy-soft)" : "";
  renderPendingStamps();
});

signerPickerBtn.addEventListener("click", () => {
  if ((health?.signers.length ?? 0) <= 1) return;
  const open = signerMenu.classList.toggle("hidden") === false;
  signerPickerBtn.setAttribute("aria-expanded", String(open));
});

document.addEventListener("click", (e) => {
  if (!signerPickerWrap.contains(e.target as Node)) signerMenu.classList.add("hidden");
  if (!reasonComboWrap.contains(e.target as Node)) reasonMenu.classList.add("hidden");
});

document.addEventListener("keydown", (e) => {
  const inInput = ["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName ?? "");
  if (e.key === "Escape") {
    closeDrawer();
    closeValidationModal();
    signerMenu.classList.add("hidden");
    reasonMenu.classList.add("hidden");
    if (selectedStampId !== null) {
      selectedStampId = null;
      renderPendingStamps();
    }
  } else if (!inInput && (e.key === "Delete" || e.key === "Backspace") && selectedStampId !== null) {
    e.preventDefault();
    pendingStamps = pendingStamps.filter((p) => p.id !== selectedStampId);
    selectedStampId = null;
    renderPendingStamps();
  }
});

// Tauri native drag-and-drop PDF onto window
listen<{ paths: string[] }>("tauri://drag-drop", (event) => {
  const pdf = event.payload.paths?.find((p) => p.toLowerCase().endsWith(".pdf"));
  if (pdf) openPdfByPath(pdf);
});

// Startup: check health + check if app was launched by dropping a PDF onto the .exe
refreshHealth();
invoke<string | null>("get_initial_pdf_path").then((p) => {
  if (p) openPdfByPath(p);
});
