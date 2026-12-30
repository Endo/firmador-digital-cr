import "./style.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import * as pdfjsLib from "pdfjs-dist";
import pdfWorkerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import { renderAsync as renderDocxAsync } from "docx-preview";

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

// ---------- Types matching Rust Tauri IPC commands ----------
interface DetectedDriver {
  name: string;
  path: string;
  cards_found: number;
}

interface AvailableSigner {
  slot_index: number;
  pkcs11_path: string;
  driver_name: string;
  token_label: string;
  cn: string;
  display_name: string;
  cedula: string | null;
  issuer: string;
  valid_until: string | null;
  is_expired: boolean;
  days_until_expiry: number | null;
}

interface HealthStatus {
  drivers_ok: boolean;
  drivers_path: string | null;
  detected_drivers: DetectedDriver[];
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
  reason: string | null;
  page: number | null;
  rect: [number, number, number, number] | null;
  status: string;
  pades_level: string;
  integrity_ok: boolean;
  cert_valid: boolean;
  chain_trusted: boolean;
  trust_anchor: string | null;
  is_hacienda_atv: boolean;
  timestamp_ok: boolean;
  is_valid_overall: boolean;
}

interface OpenedPdfResponse {
  path: string;
  file_name: string;
  file_kind: string;
  format_label: string;
  file_size: number;
  sha256_hex: string;
  bytes_base64: string;
  asice_entries: string[];
  existing_signatures: ExistingSignature[];
}

interface StampPlacementInput {
  page: number; // 1-based
  x: number; // PDF points from left
  y: number; // PDF points from bottom
  width_pt?: number;
  height_pt?: number;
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
  scale: number; // proportional user resize multiplier (0.55..2.2, default 1.0)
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
interface DocxFloatingStamp {
  sectionIndex: number;
  anchorParagraphIndex: number;
  xCss: number; // unscaled CSS px relative to section.docx left
  yCss: number; // unscaled CSS px relative to section.docx top
  scale: number; // proportional user resize multiplier (0.55..2.2, default 1.0)
}

const STAMP_MIN_SCALE = 0.55;
const STAMP_MAX_SCALE = 2.2;
let suppressNextPageClick = false;

function armSuppressNextPageClick() {
  suppressNextPageClick = true;
}

function releaseSuppressNextPageClick() {
  window.setTimeout(() => {
    suppressNextPageClick = false;
  }, 0);
}

let _measureCtx: CanvasRenderingContext2D | null = null;
function measureTextPx(text: string, font: string): number {
  if (!_measureCtx) {
    _measureCtx = document.createElement("canvas").getContext("2d");
  }
  if (!_measureCtx) return text.length * 6;
  _measureCtx.font = font;
  return _measureCtx.measureText(text).width;
}

/** Exact smart-fit PDF stamp base footprint (pt) measured with real font metrics — zero crop, zero dead space. */
function computePdfStampSizePt(signerName: string, reason: string): { w: number; h: number } {
  const h = reason ? 36 : 28;
  const dateSample = "Firmado digitalmente · 2026-12-29 20:50 -06:00";
  // Measure at 1pt = 1px in Segoe UI (same font rendered in preview), add tiny 4pt safety buffer
  const nameW = measureTextPx(signerName, '700 8.4px "Segoe UI", -apple-system, sans-serif');
  const dateW = measureTextPx(dateSample, '400 6.4px "Segoe UI", -apple-system, sans-serif');
  const reasonW = reason
    ? measureTextPx(`Razón: ${reason}`, '400 6.2px "Segoe UI", -apple-system, sans-serif')
    : 0;
  const textW = Math.max(nameW, dateW, reasonW);
  // pad_left (6) + icon (12) + gap (5.5) + pad_right (6) + safety (5) = 34.5pt
  const w = Math.ceil(Math.max(136, Math.min(270, 34.5 + textW)));
  return { w, h };
}

/** Exact smart-fit Word (.docx) stamp base footprint in CSS 96dpi px (1pt = 4/3 px). */
function computeDocxStampSizeCss(signerName: string, reason: string): { w: number; h: number } {
  const h = reason ? 74 : 60;
  const nameW = measureTextPx(signerName, '700 11.2px "Segoe UI", -apple-system, sans-serif');
  const dateW = measureTextPx("2026-12-29 20:50 -06:00", '500 9.5px "Consolas", monospace');
  const hdrW = measureTextPx("FIRMADO DIGITALMENTE POR", '600 8px "Segoe UI", -apple-system, sans-serif');
  const reasonW = reason
    ? measureTextPx(`Razón: ${reason}`, '400 8.5px "Segoe UI", -apple-system, sans-serif')
    : 0;
  const textW = Math.max(nameW, dateW, hdrW, reasonW);
  const w = Math.ceil(Math.max(176, Math.min(340, 28 + textW)));
  return { w, h };
}

let health: HealthStatus | null = null;
let activeSignerKey: string | null = null;
let loadedPdfPath: string | null = null;
let loadedFileKind = "pdf";
let loadedFormatLabel = "PAdES-B-LTA (PDF nativo)";
let docxFloatingStamp: DocxFloatingStamp | null = null;
let docxSections: HTMLElement[] = [];
let docxSectionFirstPIndex: number[] = [];
let docxWarnConfirmed = false;
let docxScaleHost: HTMLDivElement | null = null;
let lastSignedPath: string | null = null;
let existingSignatures: ExistingSignature[] = [];
let renderedPages: RenderedPageMeta[] = [];
let pendingStamps: PendingStamp[] = [];
let undoStack: PendingStamp[][] = [];
let redoStack: PendingStamp[][] = [];
let nextStampId = 1;

function cloneStamps(list: PendingStamp[]): PendingStamp[] {
  return list.map((s) => ({ ...s }));
}

function pushUndoSnapshot(snapshot?: PendingStamp[]) {
  undoStack.push(cloneStamps(snapshot ?? pendingStamps));
  if (undoStack.length > 50) undoStack.shift();
  redoStack = [];
}

function undoStamps() {
  if (undoStack.length === 0) return;
  redoStack.push(cloneStamps(pendingStamps));
  pendingStamps = undoStack.pop()!;
  if (selectedStampId !== null && !pendingStamps.some((s) => s.id === selectedStampId)) {
    selectedStampId = null;
  }
  renderPendingStamps();
}

function redoStamps() {
  if (redoStack.length === 0) return;
  undoStack.push(cloneStamps(pendingStamps));
  pendingStamps = redoStack.pop()!;
  if (selectedStampId !== null && !pendingStamps.some((s) => s.id === selectedStampId)) {
    selectedStampId = null;
  }
  renderPendingStamps();
}
let selectedStampId: number | null = null;
let stampMode = false;
let currentPdfDoc: pdfjsLib.PDFDocumentProxy | null = null;
let zoomLevel = 1.0;
let basePageWidth = 680;
let zoomRenderTimer: number | null = null;
let renderSeq = 0;

// ---------- DOM Elements ----------
const openPdfBtn = document.getElementById("openPdfBtn") as HTMLButtonElement;
const dropzoneBtn = document.getElementById("dropzoneBtn") as HTMLButtonElement;
const loadedDocMeta = document.getElementById("loadedDocMeta") as HTMLDivElement;
const docFileName = document.getElementById("docFileName") as HTMLSpanElement;
const viewerControls = document.getElementById("viewerControls") as HTMLDivElement;
const topPageIndicator = document.getElementById("topPageIndicator") as HTMLSpanElement;
const zoomOutBtn = document.getElementById("zoomOutBtn") as HTMLButtonElement;
const zoomResetBtn = document.getElementById("zoomResetBtn") as HTMLButtonElement;
const zoomInBtn = document.getElementById("zoomInBtn") as HTMLButtonElement;
const sigCountPill = document.getElementById("sigCountPill") as HTMLButtonElement;
const sigCountText = document.getElementById("sigCountText") as HTMLSpanElement;

const signerPickerWrap = document.getElementById("signerPickerWrap") as HTMLDivElement;
const signerLoadingView = document.getElementById("signerLoadingView") as HTMLDivElement;
const signerLoadedView = document.getElementById("signerLoadedView") as HTMLDivElement;
const signerPickerBtn = document.getElementById("signerPickerBtn") as HTMLButtonElement;
const signerHeaderLabel = document.getElementById("signerHeaderLabel") as HTMLSpanElement;
const signerStatusBadge = document.getElementById("signerStatusBadge") as HTMLSpanElement;
const signerBtnName = document.getElementById("signerBtnName") as HTMLSpanElement;
const signerCedulaInline = document.getElementById("signerCedulaInline") as HTMLSpanElement;
const signerChevron = document.getElementById("signerChevron") as unknown as SVGElement;
const signerInfoBtn = document.getElementById("signerInfoBtn") as HTMLButtonElement;
const certInfoPopover = document.getElementById("certInfoPopover") as HTMLDivElement;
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
const doneBannerWrap = document.getElementById("doneBannerWrap") as HTMLDivElement;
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
const sigPopover = document.getElementById("sigPopover") as HTMLDivElement;
const sigPopoverContent = document.getElementById("sigPopoverContent") as HTMLDivElement;
const closeSigPopoverBtn = document.getElementById("closeSigPopoverBtn") as HTMLButtonElement;
const docxWarnModal = document.getElementById("docxWarnModal") as HTMLDivElement;
const docxWarnBackdrop = document.getElementById("docxWarnBackdrop") as HTMLDivElement;
const docxWarnCancelBtn = document.getElementById("docxWarnCancelBtn") as HTMLButtonElement;
const docxWarnContinueBtn = document.getElementById("docxWarnContinueBtn") as HTMLButtonElement;

const reasonComboWrap = document.getElementById("reasonComboWrap") as HTMLDivElement;
const reasonField = document.getElementById("reasonField") as HTMLInputElement;
const clearReasonBtn = document.getElementById("clearReasonBtn") as HTMLButtonElement;
const reasonDropBtn = document.getElementById("reasonDropBtn") as HTMLButtonElement;
const reasonMenu = document.getElementById("reasonMenu") as HTMLDivElement;
const reasonOptions = document.getElementById("reasonOptions") as HTMLDivElement;

const clearStampsBtn = document.getElementById("clearStampsBtn") as HTMLButtonElement;
const addStampModeBtn = document.getElementById("addStampModeBtn") as HTMLButtonElement;
const addStampModeLabel = document.getElementById("addStampModeLabel") as HTMLSpanElement;
const signCta = document.getElementById("signCta") as HTMLButtonElement;
const signCtaLabel = document.getElementById("signCtaLabel") as HTMLSpanElement;

const signModal = document.getElementById("signModal") as HTMLDivElement;
const signModalBackdrop = document.getElementById("signModalBackdrop") as HTMLDivElement;
const modalPinView = document.getElementById("modalPinView") as HTMLDivElement;
const modalProgressView = document.getElementById("modalProgressView") as HTMLDivElement;
const modalDocName = document.getElementById("modalDocName") as HTMLSpanElement;
const drawerSignerName = document.getElementById("drawerSignerName") as HTMLSpanElement;
const drawerSignerId = document.getElementById("drawerSignerId") as HTMLSpanElement;
const drawerPosSummary = document.getElementById("drawerPosSummary") as HTMLSpanElement;
const drawerPinInput = document.getElementById("drawerPinInput") as HTMLInputElement;
const togglePinVisBtn = document.getElementById("togglePinVisBtn") as HTMLButtonElement;
const pinEyeOpen = document.getElementById("pinEyeOpen") as unknown as SVGElement;
const pinEyeOff = document.getElementById("pinEyeOff") as unknown as SVGElement;
const pinError = document.getElementById("pinError") as HTMLParagraphElement;
const verticalSpine = document.getElementById("verticalSpine") as HTMLDivElement;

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

function signerKeyOf(s: AvailableSigner): string {
  return `${s.pkcs11_path}#${s.slot_index}`;
}

function getActiveSigner(): AvailableSigner | null {
  if (!health || health.signers.length === 0) return null;
  if (activeSignerKey !== null) {
    const found = health.signers.find((s) => signerKeyOf(s) === activeSignerKey);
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

// ---------- Health & Signer UI (Progressive Staged Check + Silent Live Auto-Polling) ----------
let healthCheckSeq = 0;
let lastHealthFingerprint = "";
let healthPollBusy = false;

function healthFingerprint(h: HealthStatus): string {
  return [
    h.ready,
    h.drivers_ok,
    h.detected_drivers.map((d) => `${d.name}:${d.cards_found}`).join(","),
    h.reader_ok,
    h.bccr_ok,
    h.signers.map((s) => `${s.pkcs11_path}#${s.slot_index}:${s.cn}`).join(","),
  ].join("|");
}

function renderDriversDetailHtml(h: HealthStatus, driverDetail: string): string {
  const driverCount = h.detected_drivers.length;
  if (driverCount <= 1) return escapeHtml(driverDetail);
  const listHtml = h.detected_drivers
    .map(
      (d) =>
        `<div class="flex items-center justify-between gap-2 text-[11px] py-0.5"><span class="font-mono text-slate-700 truncate">${escapeHtml(d.name)}</span><span class="shrink-0 ${d.cards_found > 0 ? "text-emerald-600 font-medium" : "text-slate-400"}">${d.cards_found > 0 ? `${d.cards_found} tarj.` : "—"}</span></div>`
    )
    .join("");
  return `
    <button id="toggleDriversBtn" type="button" class="inline-flex items-center gap-1 text-xs text-slate-600 hover:text-slate-900 cursor-pointer">
      <span>${escapeHtml(driverDetail)}</span>
      <svg id="driversChevron" width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" class="transition-transform duration-150"><polyline points="9 6 15 12 9 18"/></svg>
    </button>
    <div id="driversSummaryList" class="hidden mt-1.5 pt-1.5 border-t border-slate-100 space-y-0.5">${listHtml}</div>`;
}

function wireDriversToggle() {
  const tBtn = document.getElementById("toggleDriversBtn");
  const listEl = document.getElementById("driversSummaryList");
  const chevEl = document.getElementById("driversChevron");
  tBtn?.addEventListener("click", () => {
    const opened = listEl?.classList.toggle("hidden") === false;
    if (chevEl) chevEl.style.transform = opened ? "rotate(90deg)" : "";
  });
}

function applyHealthFinalState(h: HealthStatus) {
  overallStatusBadge.className = h.ready
    ? "text-xs font-semibold px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200/80"
    : "text-xs font-semibold px-2 py-0.5 rounded-full bg-rose-50 text-rose-600 border border-rose-200/80";
  overallStatusBadge.textContent = h.summary;

  gutterRetryBtn.style.display = h.ready ? "none" : "inline-flex";

  if (!h.ready) {
    if (!h.drivers_ok) {
      recoveryTitle.textContent = "Drivers de Firma Digital no encontrados";
      recoveryDesc.textContent = "Instale los drivers oficiales del BCCR (soportefirmadigital.com) y vuelva a verificar.";
    } else if (!h.reader_ok) {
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

  renderSignerUI();
  renderPendingStamps();
  updateSignButtonState();
}

function applyHealthInPlace(h: HealthStatus) {
  const driverCount = h.detected_drivers.length;
  const driverDetail = !h.drivers_ok
    ? "No instalados"
    : driverCount === 1
      ? "Instalados"
      : `${driverCount} detectados`;
  const cardDetail = h.signers.length === 0
    ? "Sin tarjeta"
    : h.signers.length === 1
      ? "1 tarjeta"
      : `${h.signers.length} tarjetas`;

  const items = [
    { ok: h.drivers_ok, detail: driverDetail },
    { ok: h.reader_ok, detail: cardDetail },
    { ok: h.bccr_ok, detail: h.bccr_ok ? "En línea" : "Sin conexión" },
  ];

  for (let i = 0; i < items.length; i++) {
    const dot = document.getElementById(`prereqDot${i}`);
    const line = document.getElementById(`prereqLine${i}`);
    const det = document.getElementById(`prereqDetail${i}`);
    if (dot) {
      dot.className = `w-2.5 h-2.5 rounded-full relative z-10 transition-all duration-300 ${
        items[i].ok
          ? "bg-emerald-500 ring-4 ring-emerald-500/15"
          : "bg-rose-500 ring-4 ring-rose-500/15"
      }`;
    }
    if (line) {
      line.className = `w-[1.5px] h-8 -mb-3.5 transition-colors duration-300 ${
        items[i].ok ? "bg-emerald-400/50" : "bg-rose-200"
      }`;
    }
    if (det) {
      if (i === 0 && driverCount > 1) {
        det.innerHTML = renderDriversDetailHtml(h, driverDetail);
        wireDriversToggle();
      } else {
        det.textContent = items[i].detail;
      }
      det.classList.remove("opacity-0");
      det.classList.add("opacity-100");
    }
  }
  applyHealthFinalState(h);
}

function renderHealthSkeleton() {
  overallStatusBadge.className = "text-xs font-semibold px-2 py-0.5 rounded-full bg-slate-100 text-slate-500 pulse-soft";
  overallStatusBadge.textContent = "Conectando…";
  gutterRetryBtn.style.display = "none";
  recoveryCard.classList.add("hidden");

  // Show clean animated "Buscando certificado..." state in header
  signerLoadingView.style.display = "flex";
  signerLoadedView.style.display = "none";
  signerLoadedView.classList.remove("opacity-100");
  signerLoadedView.classList.add("opacity-0");

  const labels = ["Drivers", "Lector USB", "Conexión BCCR"];
  verticalPrereqSpine.innerHTML = labels
    .map((label, i) => {
      const isLast = i === labels.length - 1;
      return `
        <div class="relative flex items-start gap-3">
          <div class="relative flex flex-col items-center shrink-0 w-3.5 pt-[4px]">
            <span id="prereqDot${i}" class="w-2.5 h-2.5 rounded-full bg-slate-300 ring-4 ring-slate-200/60 relative z-10 transition-all duration-300"></span>
            ${!isLast ? `<span id="prereqLine${i}" class="w-[1.5px] h-8 bg-slate-200 -mb-3.5 transition-colors duration-300"></span>` : ""}
          </div>
          <div class="min-w-0 leading-snug">
            <div class="text-[13px] font-semibold text-slate-900">${label}</div>
            <div id="prereqDetail${i}" class="text-xs text-slate-500 mt-0.5 min-h-[16px] opacity-0 transition-opacity duration-300">&nbsp;</div>
          </div>
        </div>`;
    })
    .join("");
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => window.setTimeout(r, ms));
}

async function refreshHealth() {
  const seq = ++healthCheckSeq;
  healthPollBusy = true;
  renderHealthSkeleton();

  try {
    const res = await invoke<HealthStatus>("check_health");
    if (seq !== healthCheckSeq) return;
    health = res;
    lastHealthFingerprint = healthFingerprint(res);
    if (health.signers.length > 0 && activeSignerKey === null) {
      activeSignerKey = signerKeyOf(health.signers[0]);
    }

    const driverCount = health.detected_drivers.length;
    const driverDetail = !health.drivers_ok
      ? "No instalados"
      : driverCount === 1
        ? "Instalados"
        : `${driverCount} detectados`;

    const cardDetail = health.signers.length === 0
      ? "Sin tarjeta"
      : health.signers.length === 1
        ? "1 tarjeta"
        : `${health.signers.length} tarjetas`;

    const items = [
      { ok: health.drivers_ok, detail: driverDetail },
      { ok: health.reader_ok, detail: cardDetail },
      { ok: health.bccr_ok, detail: health.bccr_ok ? "En línea" : "Sin conexión" },
    ];

    for (let i = 0; i < items.length; i++) {
      await sleep(i === 0 ? 180 : 260);
      if (seq !== healthCheckSeq) return;
      const dot = document.getElementById(`prereqDot${i}`);
      const line = document.getElementById(`prereqLine${i}`);
      const det = document.getElementById(`prereqDetail${i}`);
      if (dot) {
        dot.className = `w-2.5 h-2.5 rounded-full relative z-10 transition-all duration-300 ${
          items[i].ok
            ? "bg-emerald-500 ring-4 ring-emerald-500/15"
            : "bg-rose-500 ring-4 ring-rose-500/15"
        }`;
      }
      if (line) {
        line.className = `w-[1.5px] h-8 -mb-3.5 transition-colors duration-300 ${
          items[i].ok ? "bg-emerald-400/50" : "bg-rose-200"
        }`;
      }
      if (det) {
        if (i === 0 && driverCount > 1) {
          det.innerHTML = renderDriversDetailHtml(health, driverDetail);
          wireDriversToggle();
        } else {
          det.textContent = items[i].detail;
        }
        det.classList.remove("opacity-0");
        det.classList.add("opacity-100");
      }
    }

    await sleep(450);
    if (seq !== healthCheckSeq) return;
    applyHealthFinalState(health);
  } catch (err) {
    console.error("Health check failed:", err);
  } finally {
    healthPollBusy = false;
  }
}

async function silentPollHealth() {
  // Never poll while a signing modal/operation is active or another check is running
  if (healthPollBusy || !signModal.classList.contains("hidden")) return;
  healthPollBusy = true;
  try {
    const res = await invoke<HealthStatus>("check_health");
    const fp = healthFingerprint(res);
    if (fp !== lastHealthFingerprint) {
      health = res;
      lastHealthFingerprint = fp;
      if (health.signers.length > 0 && !health.signers.some((s) => signerKeyOf(s) === activeSignerKey)) {
        activeSignerKey = signerKeyOf(health.signers[0]);
      } else if (health.signers.length === 0) {
        activeSignerKey = null;
      }
      applyHealthInPlace(health);
    }
  } catch {
    // Ignore transient poll errors silently
  } finally {
    healthPollBusy = false;
  }
}

function renderCertInfoPopover(cur: AvailableSigner) {
  const expiringSoon = !cur.is_expired && cur.days_until_expiry !== null && cur.days_until_expiry <= 30;
  const expText = cur.valid_until
    ? cur.is_expired
      ? `Venció el ${cur.valid_until}`
      : `Válido hasta el ${cur.valid_until}`
    : "No disponible";
  const expColor = cur.is_expired
    ? "text-rose-600 font-semibold"
    : expiringSoon
      ? "text-amber-700 font-semibold"
      : "text-slate-800";

  certInfoPopover.innerHTML = `
    <div class="pb-3 border-b border-slate-100">
      <div class="text-[10px] font-semibold uppercase tracking-wider text-slate-400">Certificado de Firma Digital</div>
      <div class="text-xs font-bold text-slate-950 mt-0.5 truncate">${escapeHtml(cur.display_name)}</div>
    </div>
    <div class="py-3 space-y-2 text-[11.5px]">
      ${cur.cedula ? `<div class="flex justify-between gap-3"><span class="text-slate-500">Identificación</span><span class="font-mono font-medium text-slate-900">${escapeHtml(cur.cedula)}</span></div>` : ""}
      <div class="flex justify-between gap-3"><span class="text-slate-500 shrink-0">Autoridad emisora</span><span class="text-slate-800 text-right">${escapeHtml(cur.issuer)}</span></div>
      <div class="flex justify-between gap-3"><span class="text-slate-500">Vigencia</span><span class="font-mono ${expColor}">${escapeHtml(expText)}</span></div>
      <div class="flex justify-between gap-3"><span class="text-slate-500">Controlador</span><span class="font-mono text-slate-600">${escapeHtml(cur.driver_name)}</span></div>
    </div>
    <div class="pt-2 border-t border-slate-100 text-[10.5px] text-slate-400">
      Certificado de Firma Digital · BCCR Costa Rica
    </div>`;
}

function renderSignerUI() {
  const cur = getActiveSigner();
  const signers = health?.signers ?? [];
  const multiple = signers.length > 1;
  const wasLoading = signerLoadingView.style.display !== "none";

  signerLoadingView.style.display = "none";
  signerLoadedView.style.display = "flex";
  if (wasLoading) {
    signerLoadedView.classList.remove("opacity-100");
    signerLoadedView.classList.add("opacity-0");
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        signerLoadedView.classList.remove("opacity-0");
        signerLoadedView.classList.add("opacity-100");
      });
    });
  } else {
    signerLoadedView.classList.remove("opacity-0");
    signerLoadedView.classList.add("opacity-100");
  }

  if (!cur) {
    signerHeaderLabel.textContent = "Identidad de firma";
    signerStatusBadge.style.display = "none";
    signerBtnName.textContent = "Sin certificado detectado";
    signerBtnName.className = "text-[12px] font-semibold tracking-tight text-slate-500 truncate";
    signerCedulaInline.style.display = "none";
    signerInfoBtn.style.display = "none";
    certInfoPopover.classList.add("hidden");
    signerChevron.classList.add("hidden");
    signerPickerBtn.disabled = true;
    signerPickerBtn.classList.remove("cursor-pointer");
    signerPickerBtn.classList.add("cursor-default");
    return;
  }

  const expiringSoon = !cur.is_expired && cur.days_until_expiry !== null && cur.days_until_expiry <= 30;

  if (cur.is_expired) {
    signerStatusBadge.className =
      "inline-flex items-center text-[10px] font-semibold px-2 py-[1px] rounded-full border shrink-0 bg-rose-50 text-rose-700 border-rose-200/90";
    signerStatusBadge.textContent = "Certificado vencido";
  } else if (expiringSoon) {
    signerStatusBadge.className =
      "inline-flex items-center text-[10px] font-semibold px-2 py-[1px] rounded-full border shrink-0 bg-amber-50 text-amber-700 border-amber-200/90";
    signerStatusBadge.textContent = "Próximo a vencer";
  } else {
    signerStatusBadge.className =
      "inline-flex items-center text-[10px] font-semibold px-2 py-[1px] rounded-full border shrink-0 bg-emerald-50 text-emerald-700 border-emerald-200/80";
    signerStatusBadge.textContent = "Certificado válido";
  }
  signerStatusBadge.style.display = "inline-flex";

  signerHeaderLabel.textContent = "Identidad de firma";
  signerBtnName.textContent = cur.display_name;
  signerBtnName.className = "text-[12.5px] font-bold tracking-tight text-slate-950 truncate";

  if (cur.cedula) {
    signerCedulaInline.textContent = cur.cedula;
    signerCedulaInline.style.display = "inline";
  } else {
    signerCedulaInline.style.display = "none";
  }

  signerInfoBtn.style.display = "flex";
  renderCertInfoPopover(cur);

  signerChevron.classList.toggle("hidden", !multiple);
  signerPickerBtn.disabled = !multiple;
  signerPickerBtn.classList.toggle("cursor-pointer", multiple);
  signerPickerBtn.classList.toggle("cursor-default", !multiple);

  if (multiple) {
    const curKey = signerKeyOf(cur);
    const ordered = [cur, ...signers.filter((s) => signerKeyOf(s) !== curKey)];
    signerOptions.innerHTML = ordered
      .map((s) => {
        const key = signerKeyOf(s);
        const isCur = key === curKey;
        const expTxt = s.valid_until
          ? s.is_expired
            ? ` · Venció ${s.valid_until}`
            : ` · Vence ${s.valid_until}`
          : "";
        return `
          <button data-signer-key="${escapeHtml(key)}" class="signer-opt focus-ring w-full text-left px-3 py-2.5 rounded-[10px] flex items-center justify-between gap-2 transition cursor-pointer ${isCur ? "border-l-[3px]" : "hover:bg-slate-100"}" style="${isCur ? "background: var(--navy-soft); border-left-color: var(--navy);" : ""}">
            <div class="min-w-0">
              <div class="text-xs font-semibold truncate text-slate-900">${escapeHtml(s.display_name)}</div>
              <div class="text-[11px] font-mono text-slate-500 truncate">${escapeHtml(s.cedula ?? s.token_label)}${escapeHtml(expTxt)}</div>
              <div class="text-[10px] text-slate-400 truncate">${escapeHtml(s.issuer)}</div>
            </div>
            ${isCur ? `<span class="shrink-0 text-[10px] font-semibold px-2 py-0.5 rounded-full text-white" style="background: var(--navy);">✓ Actual</span>` : ""}
          </button>`;
      })
      .join("");

    signerOptions.querySelectorAll<HTMLButtonElement>(".signer-opt").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeSignerKey = btn.dataset.signerKey ?? null;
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

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function renderCrispDocxStampPngBase64(signerName: string, dateStr: string, reason: string): string {
  // 3x Retina canvas matching the smart-fit CSS footprint for razor-sharp Word print quality
  const scale = 3;
  const { w, h } = computeDocxStampSizeCss(signerName, reason);
  const canvas = document.createElement("canvas");
  canvas.width = w * scale;
  canvas.height = h * scale;
  const ctx = canvas.getContext("2d")!;
  ctx.scale(scale, scale);

  // Crisp white card with subtle slate border + dark navy left accent bar
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, w, h);
  ctx.strokeStyle = "#cbd5e1";
  ctx.lineWidth = 1;
  ctx.strokeRect(0.5, 0.5, w - 1, h - 1);
  ctx.fillStyle = "#1e293b";
  ctx.fillRect(0, 0, 4, h);

  // Clean Segoe UI typography matching the live preview 1:1
  ctx.fillStyle = "#64748b";
  ctx.font = '600 8px "Segoe UI", -apple-system, sans-serif';
  ctx.fillText("FIRMADO DIGITALMENTE POR", 12, 18);

  ctx.fillStyle = "#0f172a";
  ctx.font = '700 11.2px "Segoe UI", -apple-system, sans-serif';
  ctx.fillText(signerName, 12, 35, w - 20);

  ctx.fillStyle = "#475569";
  ctx.font = '500 9.5px "Consolas", "Segoe UI", monospace';
  ctx.fillText(dateStr, 12, 51, w - 20);

  if (reason) {
    ctx.fillStyle = "#64748b";
    ctx.font = '400 8.5px "Segoe UI", -apple-system, sans-serif';
    ctx.fillText(`Razón: ${reason}`, 12, 65, w - 20);
  }

  const dataUrl = canvas.toDataURL("image/png");
  return dataUrl.replace(/^data:image\/png;base64,/, "");
}

function renderDocxVisualStamp() {
  document.querySelectorAll(".docx-visual-stamp").forEach((n) => n.remove());
  if (loadedFileKind !== "docx" || !docxFloatingStamp) {
    updateSignButtonState();
    return;
  }
  const sec = docxSections[docxFloatingStamp.sectionIndex];
  if (!sec) {
    updateSignButtonState();
    return;
  }
  const signer = getActiveSigner();
  const cn = signer?.cn ?? "FIRMA DIGITAL";
  const reason = sanitizeReason(reasonField.value);
  const dateStr = formatNowCR();
  const st = docxFloatingStamp;

  const { w: baseW, h: baseH } = computeDocxStampSizeCss(cn, reason);
  const curW = Math.round(baseW * st.scale);
  const curH = Math.round(baseH * st.scale);

  const stampEl = document.createElement("div");
  stampEl.className = "docx-visual-stamp absolute z-20 cursor-grab active:cursor-grabbing select-none";
  stampEl.style.left = `${st.xCss}px`;
  stampEl.style.top = `${st.yCss}px`;
  stampEl.innerHTML = `
    <div class="relative p-1 -m-1 rounded-[3px] border border-dotted border-emerald-600">
      <div class="docx-stamp-viewport relative overflow-hidden" style="width:${curW}px; height:${curH}px;">
        <div class="docx-stamp-inner flex items-center border border-slate-300 border-l-4 border-l-slate-800 rounded-[3px] bg-white/95 px-2.5 py-1.5 shadow-md" style="width:${baseW}px; height:${baseH}px; transform:scale(${st.scale}); transform-origin:top left;">
          <div class="leading-tight text-left min-w-0 w-full">
            <div class="text-[8px] uppercase tracking-wider font-semibold text-slate-500">Firmado digitalmente por</div>
            <div class="text-[11px] font-bold text-slate-950 truncate mt-0.5">${escapeHtml(cn)}</div>
            <div class="text-[9.5px] font-mono text-slate-600 mt-0.5">${dateStr}</div>
            ${reason ? `<div class="text-[8.5px] text-slate-500 truncate mt-0.5">Razón: ${escapeHtml(reason)}</div>` : ""}
          </div>
        </div>
      </div>
      <button type="button" title="Quitar sello visual" class="docx-del-stamp focus-ring absolute -top-6 right-0 w-4.5 h-4.5 rounded-full bg-red-600 hover:bg-red-700 text-white text-[9.5px] font-bold flex items-center justify-center shadow cursor-pointer z-20">✕</button>
      <span data-resize="nw" title="Redimensionar proporcionalmente" class="stamp-resize-handle absolute -top-1 -left-1 w-2.5 h-2.5 bg-white border-[1.5px] border-emerald-600 rounded-[1px] shadow-xs cursor-nwse-resize"></span>
      <span data-resize="ne" title="Redimensionar proporcionalmente" class="stamp-resize-handle absolute -top-1 -right-1 w-2.5 h-2.5 bg-white border-[1.5px] border-emerald-600 rounded-[1px] shadow-xs cursor-nesw-resize"></span>
      <span data-resize="sw" title="Redimensionar proporcionalmente" class="stamp-resize-handle absolute -bottom-1 -left-1 w-2.5 h-2.5 bg-white border-[1.5px] border-emerald-600 rounded-[1px] shadow-xs cursor-nesw-resize"></span>
      <span data-resize="se" title="Redimensionar proporcionalmente" class="stamp-resize-handle absolute -bottom-1 -right-1 w-2.5 h-2.5 bg-white border-[1.5px] border-emerald-600 rounded-[1px] shadow-xs cursor-nwse-resize"></span>
    </div>`;

  const delBtn = stampEl.querySelector<HTMLButtonElement>(".docx-del-stamp")!;
  delBtn.addEventListener("mousedown", (e) => e.stopPropagation());
  delBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    docxFloatingStamp = null;
    renderDocxVisualStamp();
  });

  const vpEl = stampEl.querySelector<HTMLDivElement>(".docx-stamp-viewport")!;
  const innerEl = stampEl.querySelector<HTMLDivElement>(".docx-stamp-inner")!;

  // Diagonal corner proportional resize handles (linear diagonal projection, zero jump)
  stampEl.querySelectorAll<HTMLElement>(".stamp-resize-handle").forEach((handle) => {
    handle.addEventListener("mousedown", (e) => {
      e.stopPropagation();
      e.preventDefault();
      armSuppressNextPageClick();
      const dir = handle.dataset.resize || "se";
      const sx = dir.includes("e") ? 1 : -1;
      const sy = dir.includes("s") ? 1 : -1;
      const startX = e.clientX;
      const startY = e.clientY;
      const origX = st.xCss;
      const origY = st.yCss;
      const origScale = st.scale;
      const origW = baseW * origScale;
      const origH = baseH * origScale;
      const diagLen = Math.hypot(origW, origH);
      const ux = (sx * origW) / diagLen;
      const uy = (sy * origH) / diagLen;
      const rightEdge = origX + origW;
      const bottomEdge = origY + origH;

      const onMove = (ev: MouseEvent) => {
        const dx = (ev.clientX - startX) / zoomLevel;
        const dy = (ev.clientY - startY) / zoomLevel;
        const proj = dx * ux + dy * uy;
        let nextScale = Math.max(
          STAMP_MIN_SCALE,
          Math.min(STAMP_MAX_SCALE, origScale * (1 + proj / diagLen))
        );

        // Clamp to page boundaries while keeping opposite corner anchored
        const maxAvailW = sx > 0 ? sec.offsetWidth - origX - 8 : rightEdge - 8;
        const maxAvailH = sy > 0 ? sec.offsetHeight - origY - 8 : bottomEdge - 8;
        nextScale = Math.min(nextScale, maxAvailW / baseW, maxAvailH / baseH);
        nextScale = Math.max(STAMP_MIN_SCALE, nextScale);

        const nextW = baseW * nextScale;
        const nextH = baseH * nextScale;
        st.scale = nextScale;
        st.xCss = sx > 0 ? origX : rightEdge - nextW;
        st.yCss = sy > 0 ? origY : bottomEdge - nextH;

        stampEl.style.left = `${st.xCss}px`;
        stampEl.style.top = `${st.yCss}px`;
        vpEl.style.width = `${nextW}px`;
        vpEl.style.height = `${nextH}px`;
        innerEl.style.transform = `scale(${st.scale})`;
      };
      const onUp = () => {
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
        st.scale = Math.round(st.scale * 1000) / 1000;
        st.xCss = Math.round(st.xCss);
        st.yCss = Math.round(st.yCss);
        stampEl.style.left = `${st.xCss}px`;
        stampEl.style.top = `${st.yCss}px`;
        releaseSuppressNextPageClick();
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    });
  });

  // Smooth free drag anywhere on the Word page (zero text reflow!)
  stampEl.addEventListener("mousedown", (e) => {
    if ((e.target as HTMLElement).closest(".docx-del-stamp, .stamp-resize-handle")) return;
    e.stopPropagation();
    e.preventDefault();
    armSuppressNextPageClick();
    const secRect = sec.getBoundingClientRect();
    const elRect = stampEl.getBoundingClientRect();
    const offsetX = (e.clientX - elRect.left) / zoomLevel;
    const offsetY = (e.clientY - elRect.top) / zoomLevel;
    const dragW = Math.round(baseW * st.scale);
    const dragH = Math.round(baseH * st.scale);
    const maxW = Math.max(8, sec.offsetWidth - dragW - 8);
    const maxH = Math.max(8, sec.offsetHeight - dragH - 8);

    const onMove = (ev: MouseEvent) => {
      const nextX = (ev.clientX - secRect.left) / zoomLevel - offsetX;
      const nextY = (ev.clientY - secRect.top) / zoomLevel - offsetY;
      st.xCss = Math.round(Math.max(8, Math.min(maxW, nextX)));
      st.yCss = Math.round(Math.max(8, Math.min(maxH, nextY)));
      stampEl.style.left = `${st.xCss}px`;
      stampEl.style.top = `${st.yCss}px`;
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      releaseSuppressNextPageClick();
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  });

  stampEl.addEventListener("click", (e) => e.stopPropagation());
  sec.appendChild(stampEl);
  updateSignButtonState();
}

function renderUniversalSummaryCard(opened: OpenedPdfResponse) {
  const ext = opened.file_name.includes(".")
    ? opened.file_name.split(".").pop()!.toUpperCase().slice(0, 6)
    : "FILE";
  const isAsiceOutput = opened.file_kind === "generic" || opened.file_kind === "asice";
  const note =
    opened.file_kind === "generic"
      ? `Este tipo de archivo se firmará dentro de un contenedor oficial <strong>ASiC-E (.asice)</strong> con XAdES-B-LTA y estampa de tiempo del BCCR, preservando el archivo original intacto.`
      : opened.file_kind === "asice"
        ? `Contenedor oficial <strong>ASiC-E</strong>. Al firmar se agregará una nueva firma XAdES-B-LTA preservando todas las firmas previas.`
        : `Firma nativa <strong>${escapeHtml(opened.format_label)}</strong> con estampa de tiempo del BCCR, compatible con Agente GAUDI y Firmador Libre.`;

  const asiceExtractHtml =
    opened.file_kind === "asice" && opened.asice_entries.length > 0
      ? `<div class="rounded-[12px] border border-slate-200/90 bg-slate-50/70 p-3.5 space-y-2">
           <div class="text-[10.5px] uppercase tracking-wider font-semibold text-slate-400">Contenido del contenedor ASiC-E</div>
           <div class="space-y-2">
             ${opened.asice_entries
               .map(
                 (entry) => `
               <div class="flex items-center justify-between gap-3 bg-white border border-slate-200/80 rounded-[9px] px-3 py-2">
                 <span class="text-xs font-medium text-slate-800 truncate">${escapeHtml(entry)}</span>
                 <button type="button" data-extract-entry="${escapeHtml(entry)}" class="extract-asice-btn focus-ring tactile-btn btn-surface h-7 px-3 rounded-[7px] text-[11px] font-semibold text-slate-700 shrink-0 cursor-pointer">Extraer archivo</button>
               </div>`
               )
               .join("")}
           </div>
         </div>`
      : "";

  pagesContainer.innerHTML = `
    <div class="my-auto w-full max-w-[540px] rounded-[18px] border border-slate-200/90 bg-white p-7 shadow-[0_12px_36px_-12px_rgba(15,23,42,0.14)] space-y-5">
      <div class="flex items-start gap-4">
        <div class="w-14 h-14 rounded-[14px] flex items-center justify-center font-mono text-xs font-bold tracking-wider text-white shrink-0 shadow-sm" style="background: var(--navy);">
          .${escapeHtml(ext)}
        </div>
        <div class="min-w-0 flex-1">
          <div class="text-base font-semibold tracking-tight text-slate-900 break-words">${escapeHtml(opened.file_name)}</div>
          <div class="flex flex-wrap items-center gap-2 mt-1.5">
            <span class="text-[11px] font-mono text-slate-500">${formatFileSize(opened.file_size)}</span>
            <span class="text-slate-300">·</span>
            <span class="text-[11px] font-semibold px-2.5 py-0.5 rounded-full ${
              isAsiceOutput
                ? "bg-slate-100 text-slate-700 border border-slate-200"
                : "bg-emerald-50 text-emerald-700 border border-emerald-200/80"
            }">${escapeHtml(opened.format_label)}</span>
          </div>
        </div>
      </div>

      ${asiceExtractHtml}

      <div class="rounded-[12px] border border-slate-200/80 bg-slate-50/80 p-3.5 space-y-1.5">
        <div class="text-[10.5px] uppercase tracking-wider font-semibold text-slate-400">Huella criptográfica SHA-256</div>
        <div class="text-[11px] font-mono text-slate-700 break-all select-all leading-relaxed">${escapeHtml(opened.sha256_hex)}</div>
      </div>

      <p class="text-xs text-slate-600 leading-relaxed">${note}</p>
    </div>`;

  pagesContainer.querySelectorAll<HTMLButtonElement>(".extract-asice-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const entry = btn.dataset.extractEntry;
      if (!entry || !loadedPdfPath) return;
      try {
        const saved = await invoke<string | null>("extract_asice_file", {
          asicePath: loadedPdfPath,
          entryName: entry,
        });
        if (saved) {
          btn.textContent = "✓ Extraído";
          setTimeout(() => {
            btn.textContent = "Extraer archivo";
          }, 2200);
        }
      } catch (err) {
        console.error("Extract ASiC-E error:", err);
      }
    });
  });
}

async function loadOpenedPdf(opened: OpenedPdfResponse) {
  loadedPdfPath = opened.path;
  loadedFileKind = opened.file_kind;
  loadedFormatLabel = opened.format_label;
  existingSignatures = opened.existing_signatures;
  pendingStamps = [];
  undoStack = [];
  redoStack = [];
  selectedStampId = null;
  docxFloatingStamp = null;
  docxSections = [];
  docxSectionFirstPIndex = [];
  docxWarnConfirmed = false;
  docxScaleHost = null;
  currentPdfDoc = null;
  renderedPages = [];
  closeValidationModal();
  closeDrawer();
  closeDocxWarnModal();
  closeSigPopover();
  certInfoPopover.classList.add("hidden");
  signerMenu.classList.add("hidden");
  doneBannerWrap.classList.remove("open");

  // Update header metadata
  docFileName.textContent = opened.file_name;
  loadedDocMeta.classList.remove("hidden");
  emptyDropzone.classList.add("hidden");
  pagesContainer.classList.remove("hidden");
  bottomActionBar.classList.remove("hidden");

  updateExistingSigPill();
  setStampMode(false);

  if (opened.file_kind === "pdf") {
    viewerControls.style.display = "flex";
    addStampModeBtn.style.display = "inline-flex";
    rightDocTrack.classList.remove("invisible");

    const binary = atob(opened.bytes_base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);

    const pdfDoc = await pdfjsLib.getDocument({
      data: bytes,
      isEvalSupported: false,
    }).promise;

    currentPdfDoc = pdfDoc;
    zoomLevel = 1.0;
    const safeAvail = pdfScrollViewport.clientWidth >= 1024
      ? pdfScrollViewport.clientWidth - 432
      : pdfScrollViewport.clientWidth - 96;
    basePageWidth = Math.min(840, Math.max(460, safeAvail));
    zoomResetBtn.textContent = "100%";
    await renderPdfPages();
  } else if (opened.file_kind === "docx") {
    viewerControls.style.display = "flex";
    addStampModeBtn.style.display = "inline-flex";
    rightDocTrack.classList.add("invisible");
    topPageIndicator.textContent = "Word";
    zoomLevel = 1.0;
    zoomResetBtn.textContent = "100%";

    const binary = atob(opened.bytes_base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);

    pagesContainer.innerHTML = "";
    const host = document.createElement("div");
    host.className = "docx-host origin-top transition-transform duration-150";
    pagesContainer.appendChild(host);
    docxScaleHost = host;

    await renderDocxAsync(bytes, host, undefined, {
      inWrapper: true,
      ignoreWidth: false,
      ignoreHeight: false,
      breakPages: true,
    });

    // Wire floating stamp ghost + click-to-place on each rendered Word page (<section class="docx">)
    docxSections = Array.from(host.querySelectorAll<HTMLElement>("section.docx"));
    docxSectionFirstPIndex = [];
    let runningPCount = 0;
    const docxSigner = getActiveSigner();
    const { w: stampW, h: stampH } = computeDocxStampSizeCss(
      docxSigner?.cn ?? "FIRMA DIGITAL",
      sanitizeReason(reasonField.value)
    );

    docxSections.forEach((sec, secIdx) => {
      docxSectionFirstPIndex.push(runningPCount);
      const pInSec = sec.querySelectorAll("article > p").length;
      runningPCount += pInSec;

      const ghost = document.createElement("div");
      ghost.className = "docx-page-ghost hidden absolute pointer-events-none border border-dashed rounded-[3px] z-10";
      ghost.style.width = `${stampW}px`;
      ghost.style.height = `${stampH}px`;
      ghost.style.borderColor = "var(--navy)";
      ghost.style.background = "var(--navy-soft)";
      ghost.innerHTML = `<span class="absolute -top-5 left-0 whitespace-nowrap rounded px-1.5 py-0.5 text-[10px] font-medium text-white shadow-sm" style="background: var(--navy);">Clic para colocar firma</span>`;
      sec.appendChild(ghost);

      sec.addEventListener("mousemove", (e) => {
        if (!stampMode || suppressNextPageClick || (e.target as HTMLElement).closest(".docx-visual-stamp")) {
          ghost.classList.add("hidden");
          return;
        }
        const r = sec.getBoundingClientRect();
        const x = (e.clientX - r.left) / zoomLevel - stampW / 2;
        const y = (e.clientY - r.top) / zoomLevel - stampH / 2;
        ghost.style.left = `${Math.max(8, Math.min(sec.offsetWidth - stampW - 8, x))}px`;
        ghost.style.top = `${Math.max(22, Math.min(sec.offsetHeight - stampH - 8, y))}px`;
        ghost.classList.remove("hidden");
      });

      sec.addEventListener("mouseleave", () => ghost.classList.add("hidden"));

      sec.addEventListener("click", (e) => {
        if (suppressNextPageClick) {
          suppressNextPageClick = false;
          return;
        }
        if (!stampMode || (e.target as HTMLElement).closest(".docx-visual-stamp")) return;
        e.stopPropagation();
        const r = sec.getBoundingClientRect();
        const x = (e.clientX - r.left) / zoomLevel - stampW / 2;
        const y = (e.clientY - r.top) / zoomLevel - stampH / 2;
        docxFloatingStamp = {
          sectionIndex: secIdx,
          anchorParagraphIndex: docxSectionFirstPIndex[secIdx] ?? 0,
          xCss: Math.round(Math.max(8, Math.min(sec.offsetWidth - stampW - 8, x))),
          yCss: Math.round(Math.max(8, Math.min(sec.offsetHeight - stampH - 8, y))),
          scale: 1.0,
        };
        ghost.classList.add("hidden");
        setStampMode(false);
        renderDocxVisualStamp();
      });
    });

    updateSignButtonState();
  } else {
    viewerControls.style.display = "none";
    addStampModeBtn.style.display = "none";
    rightDocTrack.classList.add("invisible");
    renderUniversalSummaryCard(opened);
    updateSignButtonState();
  }
}

function setZoom(nextZoom: number, immediate = false) {
  if (!currentPdfDoc && loadedFileKind !== "docx") return;
  const clamped = Math.round(Math.max(0.5, Math.min(2.5, nextZoom)) * 100) / 100;
  if (clamped === zoomLevel) return;

  if (loadedFileKind === "docx") {
    zoomLevel = clamped;
    zoomResetBtn.textContent = `${Math.round(zoomLevel * 100)}%`;
    if (docxScaleHost) {
      docxScaleHost.style.transform = `scale(${zoomLevel})`;
    }
    return;
  }

  const ratio = clamped / zoomLevel;
  zoomLevel = clamped;
  zoomResetBtn.textContent = `${Math.round(zoomLevel * 100)}%`;

  // Keep placed stamps (and undo/redo snapshots) pinned to exact PDF coordinates across zoom changes
  for (const st of pendingStamps) {
    st.x = Math.round(st.x * ratio);
    st.y = Math.round(st.y * ratio);
  }
  for (const stack of [undoStack, redoStack]) {
    for (const snap of stack) {
      for (const st of snap) {
        st.x = Math.round(st.x * ratio);
        st.y = Math.round(st.y * ratio);
      }
    }
  }

  if (zoomRenderTimer !== null) {
    window.clearTimeout(zoomRenderTimer);
    zoomRenderTimer = null;
  }

  if (immediate) {
    void renderPdfPages();
  } else {
    zoomRenderTimer = window.setTimeout(() => {
      zoomRenderTimer = null;
      void renderPdfPages();
    }, 70);
  }
}

async function renderPdfPages() {
  if (!currentPdfDoc) return;
  const seq = ++renderSeq;
  const pdfDoc = currentPdfDoc;

  const prevMaxScroll = Math.max(1, pdfScrollViewport.scrollHeight - pdfScrollViewport.clientHeight);
  const scrollRatio = pdfScrollViewport.scrollTop / prevMaxScroll;

  const fragment = document.createDocumentFragment();
  const nextRendered: RenderedPageMeta[] = [];
  const totalPages = pdfDoc.numPages;
  topPageIndicator.textContent = `Pág 1 / ${totalPages}`;
  docTrackEndLabel.textContent = `P${totalPages}`;

  const dpr = Math.min(window.devicePixelRatio || 1, 2);

  for (let pageNum = 1; pageNum <= totalPages; pageNum++) {
    const page = await pdfDoc.getPage(pageNum);
    if (seq !== renderSeq) return; // Superseded by a newer zoom/load
    const unscaledVp = page.getViewport({ scale: 1.0 });
    const targetCssWidth = Math.round(basePageWidth * zoomLevel);
    const scale = targetCssWidth / unscaledVp.width;
    const viewport = page.getViewport({ scale });

    const wrapper = document.createElement("div");
    wrapper.className = "space-y-2 shrink-0";
    wrapper.style.width = `${Math.round(viewport.width)}px`;
    wrapper.innerHTML = `
      <div class="flex items-center justify-between text-xs text-slate-500 px-1">
        <span class="font-mono font-semibold text-slate-700">Página ${pageNum}</span>
      </div>`;

    const pageEl = document.createElement("div");
    pageEl.dataset.page = String(pageNum);
    pageEl.className = "pdf-page relative bg-white rounded-[4px] paper-sheet select-none overflow-hidden mx-auto";
    pageEl.style.cursor = stampMode ? "crosshair" : "default";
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
    if (seq !== renderSeq) return;

    const smartPdfPt = computePdfStampSizePt(
      getActiveSigner()?.cn ?? "FIRMA DIGITAL",
      sanitizeReason(reasonField.value)
    );
    const ghost = document.createElement("div");
    ghost.className = "page-ghost hidden absolute pointer-events-none border border-dashed rounded-[2px]";
    ghost.style.width = `${Math.round(smartPdfPt.w * scale)}px`;
    ghost.style.height = `${Math.round(smartPdfPt.h * scale)}px`;
    ghost.style.borderColor = "var(--navy)";
    ghost.style.background = "var(--navy-soft)";
    ghost.innerHTML = `<span class="absolute -top-5 left-0 whitespace-nowrap rounded px-1.5 py-0.5 text-[10px] font-medium text-white shadow-sm" style="background: var(--navy);">Clic para colocar firma</span>`;

    pageEl.appendChild(canvas);
    pageEl.appendChild(ghost);

    // Interactive transparent hotspots over existing visible signature stamps (double-click to inspect)
    existingSignatures
      .filter((s) => s.page === pageNum && s.rect !== null)
      .forEach((sig) => {
        const [llx, lly, urx, ury] = sig.rect!;
        const x1 = Math.min(llx, urx) * scale;
        const y1 = (unscaledVp.height - Math.max(lly, ury)) * scale;
        const w = Math.abs(urx - llx) * scale;
        const h = Math.abs(ury - lly) * scale;
        if (w < 8 || h < 8) return;

        const hotspot = document.createElement("div");
        hotspot.className =
          "existing-sig-hotspot absolute rounded-[3px] border border-transparent hover:border-slate-400/70 hover:bg-slate-900/[0.03] transition-colors cursor-pointer z-[5]";
        hotspot.style.left = `${x1}px`;
        hotspot.style.top = `${y1}px`;
        hotspot.style.width = `${w}px`;
        hotspot.style.height = `${h}px`;
        hotspot.title = "Doble clic para ver detalles de la firma";

        hotspot.addEventListener("dblclick", (e) => {
          if (stampMode) return;
          e.stopPropagation();
          openSigPopover(sig, hotspot.getBoundingClientRect());
        });
        pageEl.appendChild(hotspot);
      });

    wrapper.appendChild(pageEl);
    fragment.appendChild(wrapper);

    const meta: RenderedPageMeta = {
      pageNum,
      el: pageEl,
      pdfWidthPt: unscaledVp.width,
      pdfHeightPt: unscaledVp.height,
      cssWidth: viewport.width,
      cssHeight: viewport.height,
    };
    nextRendered.push(meta);

    // Mouse hover ghost + 1-click add stamp
    const stampCssW = smartPdfPt.w * scale;
    const stampCssH = smartPdfPt.h * scale;

    pageEl.addEventListener("mousemove", (e) => {
      if (!stampMode || suppressNextPageClick || (e.target as HTMLElement).closest(".pending-stamp-node")) {
        ghost.classList.add("hidden");
        return;
      }
      const r = pageEl.getBoundingClientRect();
      const gx = Math.max(8, Math.min(r.width - stampCssW - 8, e.clientX - r.left - stampCssW / 2));
      const gy = Math.max(22, Math.min(r.height - stampCssH - 8, e.clientY - r.top - stampCssH / 2));
      ghost.style.left = `${gx}px`;
      ghost.style.top = `${gy}px`;
      ghost.classList.remove("hidden");
    });

    pageEl.addEventListener("mouseleave", () => ghost.classList.add("hidden"));

    pageEl.addEventListener("click", (e) => {
      if (suppressNextPageClick) {
        suppressNextPageClick = false;
        return;
      }
      if (!stampMode || (e.target as HTMLElement).closest(".pending-stamp-node")) return;
      pushUndoSnapshot();
      const r = pageEl.getBoundingClientRect();
      const x = Math.max(8, Math.min(r.width - stampCssW - 8, e.clientX - r.left - stampCssW / 2));
      const y = Math.max(8, Math.min(r.height - stampCssH - 8, e.clientY - r.top - stampCssH / 2));
      const id = nextStampId++;
      pendingStamps.push({ id, page: pageNum, x: Math.round(x), y: Math.round(y), scale: 1.0 });
      selectedStampId = id;
      renderPendingStamps();
    });
  }

  pagesContainer.innerHTML = "";
  pagesContainer.appendChild(fragment);
  renderedPages = nextRendered;

  const newMaxScroll = Math.max(1, pdfScrollViewport.scrollHeight - pdfScrollViewport.clientHeight);
  pdfScrollViewport.scrollTop = scrollRatio * newMaxScroll;

  updateViewportTrack();
  renderPendingStamps();
}

function updateExistingSigPill() {
  if (existingSignatures.length > 0) {
    sigCountPill.style.display = "inline-flex";
    sigCountText.textContent =
      existingSignatures.length === 1
        ? "1 firma previa"
        : `${existingSignatures.length} firmas previas`;
  } else {
    sigCountPill.style.display = "none";
  }
}

// ---------- Pending Stamps (Single-Select Emerald Dotted Box + Proportional Corner Resize + Drag + Delete) ----------
function renderPendingStamps() {
  document.querySelectorAll(".pending-stamp-node").forEach((n) => n.remove());
  const signer = getActiveSigner();
  const cn = signer?.cn ?? "FIRMA DIGITAL";
  const reason = sanitizeReason(reasonField.value);
  const dateStr = formatNowCR();
  const smartPt = computePdfStampSizePt(cn, reason);

  pendingStamps.forEach((st, idx) => {
      const pageMeta = renderedPages.find((p) => p.pageNum === st.page);
      if (!pageMeta) return;

      const pageScale = pageMeta.cssWidth / pageMeta.pdfWidthPt;
      const baseCssW = smartPt.w * pageScale;
      const baseCssH = smartPt.h * pageScale;
      const curW = Math.round(baseCssW * st.scale);
      const curH = Math.round(baseCssH * st.scale);
      const isSelected = st.id === selectedStampId;
      const handleVis = isSelected ? "opacity-100" : "opacity-0 group-hover:opacity-100";
      const iconPx = Math.max(10, Math.round(12 * pageScale));
      const padX = Math.max(4, Math.round(6 * pageScale));
      const gapPx = Math.max(4, Math.round(5.5 * pageScale));
      const namePx = (8.4 * pageScale).toFixed(2);
      const datePx = (6.4 * pageScale).toFixed(2);
      const reasonPx = (6.2 * pageScale).toFixed(2);

      const el = document.createElement("div");
      el.className = "pending-stamp-node absolute group cursor-grab active:cursor-grabbing z-10 outline-none select-none";
      el.dataset.stampId = String(st.id);
      el.tabIndex = 0;
      el.style.left = `${st.x}px`;
      el.style.top = `${st.y}px`;
      el.innerHTML = `
        <div class="stamp-frame relative p-1 -m-1 rounded-[3px] ${isSelected ? "border border-dotted border-emerald-600" : "border border-transparent hover:border-dotted hover:border-emerald-600/50"} transition-colors">
          <div class="stamp-viewport relative overflow-hidden" style="width:${curW}px; height:${curH}px;">
            <div class="stamp-inner inline-flex items-center border border-neutral-300 rounded-[2px] bg-neutral-50/95 shadow-sm overflow-hidden" style="width:${baseCssW}px; height:${baseCssH}px; padding:0 ${padX}px; gap:${gapPx}px; transform:scale(${st.scale}); transform-origin:top left;">
              <svg width="${iconPx}" height="${iconPx}" viewBox="0 0 24 24" fill="none" stroke="#111827" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="shrink-0">
                <rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>
              </svg>
              <div class="leading-tight text-left min-w-0 flex-1">
                <div class="font-bold text-neutral-950 truncate" style="font-size:${namePx}px; line-height:1.2;">${escapeHtml(cn)}</div>
                <div class="text-neutral-600 tabular-nums truncate" style="font-size:${datePx}px; line-height:1.2;">Firmado digitalmente · ${dateStr}</div>
                ${reason ? `<div class="text-neutral-500 truncate" style="font-size:${reasonPx}px; line-height:1.2;">Razón: ${escapeHtml(reason)}</div>` : ""}
              </div>
            </div>
          </div>
          <span class="absolute -top-6 left-0 w-4 h-4 rounded-full text-[9px] font-bold text-white flex items-center justify-center shadow pointer-events-none z-20" style="background: var(--navy);">${idx + 1}</span>
          <button data-del="${st.id}" title="Eliminar esta firma (Supr)" class="delete-stamp-btn absolute -top-6 right-0 w-4.5 h-4.5 rounded-full bg-red-600 hover:bg-red-700 text-white text-[9.5px] font-bold flex items-center justify-center shadow cursor-pointer transition z-20">✕</button>
          <span data-resize="nw" title="Redimensionar proporcionalmente" class="stamp-resize-handle ${handleVis} transition-opacity absolute -top-1 -left-1 w-2.5 h-2.5 bg-white border-[1.5px] border-emerald-600 rounded-[1px] shadow-xs cursor-nwse-resize"></span>
          <span data-resize="ne" title="Redimensionar proporcionalmente" class="stamp-resize-handle ${handleVis} transition-opacity absolute -top-1 -right-1 w-2.5 h-2.5 bg-white border-[1.5px] border-emerald-600 rounded-[1px] shadow-xs cursor-nesw-resize"></span>
          <span data-resize="sw" title="Redimensionar proporcionalmente" class="stamp-resize-handle ${handleVis} transition-opacity absolute -bottom-1 -left-1 w-2.5 h-2.5 bg-white border-[1.5px] border-emerald-600 rounded-[1px] shadow-xs cursor-nesw-resize"></span>
          <span data-resize="se" title="Redimensionar proporcionalmente" class="stamp-resize-handle ${handleVis} transition-opacity absolute -bottom-1 -right-1 w-2.5 h-2.5 bg-white border-[1.5px] border-emerald-600 rounded-[1px] shadow-xs cursor-nwse-resize"></span>
        </div>`;

      const delBtn = el.querySelector<HTMLButtonElement>(".delete-stamp-btn")!;
      delBtn.addEventListener("mousedown", (e) => e.stopPropagation());
      delBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        pushUndoSnapshot();
        pendingStamps = pendingStamps.filter((p) => p.id !== st.id);
        if (selectedStampId === st.id) selectedStampId = null;
        renderPendingStamps();
      });

      const vpEl = el.querySelector<HTMLDivElement>(".stamp-viewport")!;
      const innerEl = el.querySelector<HTMLDivElement>(".stamp-inner")!;

      // Proportional diagonal corner resize (linear diagonal projection, anchors opposite corner)
      el.querySelectorAll<HTMLElement>(".stamp-resize-handle").forEach((handle) => {
        handle.addEventListener("mousedown", (e) => {
          e.stopPropagation();
          e.preventDefault();
          armSuppressNextPageClick();
          el.focus({ preventScroll: true });
          selectedStampId = st.id;

          const dir = handle.dataset.resize || "se";
          const sx = dir.includes("e") ? 1 : -1;
          const sy = dir.includes("s") ? 1 : -1;
          const pageRect = pageMeta.el.getBoundingClientRect();
          const startX = e.clientX;
          const startY = e.clientY;
          const beforeResize = cloneStamps(pendingStamps);
          const origX = st.x;
          const origY = st.y;
          const origScale = st.scale;
          const origW = baseCssW * origScale;
          const origH = baseCssH * origScale;
          const diagLen = Math.hypot(origW, origH);
          const ux = (sx * origW) / diagLen;
          const uy = (sy * origH) / diagLen;
          const rightEdge = origX + origW;
          const bottomEdge = origY + origH;

          const onMove = (ev: MouseEvent) => {
            const dx = ev.clientX - startX;
            const dy = ev.clientY - startY;
            const proj = dx * ux + dy * uy;
            let nextScale = Math.max(
              STAMP_MIN_SCALE,
              Math.min(STAMP_MAX_SCALE, origScale * (1 + proj / diagLen))
            );

            const maxAvailW = sx > 0 ? pageRect.width - origX - 8 : rightEdge - 8;
            const maxAvailH = sy > 0 ? pageRect.height - origY - 8 : bottomEdge - 8;
            nextScale = Math.min(nextScale, maxAvailW / baseCssW, maxAvailH / baseCssH);
            nextScale = Math.max(STAMP_MIN_SCALE, nextScale);

            const nextW = baseCssW * nextScale;
            const nextH = baseCssH * nextScale;
            st.scale = nextScale;
            st.x = sx > 0 ? origX : rightEdge - nextW;
            st.y = sy > 0 ? origY : bottomEdge - nextH;

            el.style.left = `${st.x}px`;
            el.style.top = `${st.y}px`;
            vpEl.style.width = `${nextW}px`;
            vpEl.style.height = `${nextH}px`;
            innerEl.style.transform = `scale(${st.scale})`;
            renderDocTrackMarkers();
          };
          const onUp = () => {
            window.removeEventListener("mousemove", onMove);
            window.removeEventListener("mouseup", onUp);
            st.scale = Math.round(st.scale * 1000) / 1000;
            st.x = Math.round(st.x);
            st.y = Math.round(st.y);
            el.style.left = `${st.x}px`;
            el.style.top = `${st.y}px`;
            releaseSuppressNextPageClick();
            if (st.scale !== origScale || st.x !== origX || st.y !== origY) {
              pushUndoSnapshot(beforeResize);
            }
          };
          window.addEventListener("mousemove", onMove);
          window.addEventListener("mouseup", onUp);
        });
      });

      el.addEventListener("mousedown", (e) => {
        if ((e.target as HTMLElement).closest(".delete-stamp-btn, .stamp-resize-handle")) return;
        e.stopPropagation();
        e.preventDefault();
        armSuppressNextPageClick();
        el.focus({ preventScroll: true });

        if (selectedStampId !== st.id) {
          selectedStampId = st.id;
          document.querySelectorAll(".pending-stamp-node").forEach((node) => {
            const frame = node.querySelector<HTMLElement>(".stamp-frame");
            if (frame) {
              frame.className = "stamp-frame relative p-1 -m-1 rounded-[3px] border border-transparent hover:border-dotted hover:border-emerald-600/50 transition-colors";
            }
            node.querySelectorAll<HTMLElement>(".stamp-resize-handle").forEach((h) => {
              h.classList.remove("opacity-100");
              h.classList.add("opacity-0", "group-hover:opacity-100");
            });
          });
          const myFrame = el.querySelector<HTMLElement>(".stamp-frame");
          if (myFrame) {
            myFrame.className = "stamp-frame relative p-1 -m-1 rounded-[3px] border border-dotted border-emerald-600 transition-colors";
          }
          el.querySelectorAll<HTMLElement>(".stamp-resize-handle").forEach((h) => {
            h.classList.remove("opacity-0", "group-hover:opacity-100");
            h.classList.add("opacity-100");
          });
        }

        const pageRect = pageMeta.el.getBoundingClientRect();
        const elRect = el.getBoundingClientRect();
        const offsetX = e.clientX - elRect.left;
        const offsetY = e.clientY - elRect.top;
        const maxW = pageRect.width - elRect.width - 8;
        const maxH = pageRect.height - elRect.height - 8;
        const beforeDrag = cloneStamps(pendingStamps);
        const origX = st.x;
        const origY = st.y;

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
          releaseSuppressNextPageClick();
          if (st.x !== origX || st.y !== origY) {
            pushUndoSnapshot(beforeDrag);
          }
        };
        window.addEventListener("mousemove", onMove);
        window.addEventListener("mouseup", onUp);
      });

      el.addEventListener("click", (e) => e.stopPropagation());
      pageMeta.el.appendChild(el);
    });

  updateSignButtonState();
  renderDocTrackMarkers();
}

function updateSignButtonState() {
  const ready = Boolean(health?.ready);
  const hasDoc = Boolean(loadedPdfPath);
  const hasStamps =
    (loadedFileKind === "pdf" && pendingStamps.length > 0) ||
    (loadedFileKind === "docx" && docxFloatingStamp !== null);
  clearStampsBtn.style.display = hasStamps ? "inline-flex" : "none";

  signCta.disabled = !ready || !hasDoc;
  signCta.classList.toggle("opacity-40", signCta.disabled);
  signCta.classList.toggle("cursor-not-allowed", signCta.disabled);
}

function setStampMode(active: boolean) {
  stampMode = active;
  addStampModeBtn.setAttribute("aria-pressed", String(stampMode));
  addStampModeLabel.textContent = stampMode
    ? "Haga clic para agregar firma…"
    : "Agregar sello de firma en página";
  addStampModeBtn.style.borderColor = stampMode ? "var(--navy)" : "";
  addStampModeBtn.style.background = stampMode ? "var(--navy-soft)" : "";
  addStampModeBtn.style.color = stampMode ? "var(--navy)" : "";
  pagesContainer.classList.toggle("docx-placement-active", stampMode && loadedFileKind === "docx");
  if (!stampMode) {
    document.querySelectorAll(".docx-page-ghost").forEach((g) => g.classList.add("hidden"));
  }
  renderedPages.forEach((p) => {
    p.el.style.cursor = stampMode ? "crosshair" : "default";
    if (!stampMode) {
      p.el.querySelector(".page-ghost")?.classList.add("hidden");
    }
  });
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
  const markers: Array<{ pct: number; page: number; stampId: number; kind: "committed" | "pending"; tooltip: string }> = [];

  pendingStamps.forEach((st, i) => {
    const pm = renderedPages.find((p) => p.pageNum === st.page);
    const pageH = pm?.cssHeight || 760;
    const relY = Math.min(0.95, Math.max(0.05, st.y / pageH));
    const pct = ((st.page - 1 + relY) / totalPages) * 100;
    markers.push({
      pct,
      page: st.page,
      stampId: st.id,
      kind: "pending",
      tooltip: `Su firma #${i + 1} en página ${st.page} (pendiente)`,
    });
  });

  docTrackMarkers.innerHTML = markers
    .map((m) => {
      const style = `top: ${m.pct.toFixed(1)}%; background: #161e2c; border-color: #ffffff;`;
      return `
        <button data-jump="${m.page}" data-stamp-id="${m.stampId}" style="${style}" class="jump-marker group focus-ring absolute left-1/2 -translate-x-1/2 -translate-y-1/2 w-3.5 h-3.5 rounded-full border-2 shadow hover:scale-125 transition cursor-pointer z-10" aria-label="${escapeHtml(m.tooltip)}">
          <span class="pointer-events-none opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100 transition-opacity absolute right-6 top-1/2 -translate-y-1/2 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-900 text-[11px] font-medium whitespace-nowrap shadow-lg">
            ${escapeHtml(m.tooltip)}
          </span>
        </button>`;
    })
    .join("");

  docTrackMarkers.querySelectorAll<HTMLButtonElement>(".jump-marker").forEach((b) => {
    b.addEventListener("click", () => {
      const sid = Number(b.dataset.stampId);
      const stampEl = document.querySelector<HTMLElement>(`.pending-stamp-node[data-stamp-id="${sid}"]`);
      if (stampEl) {
        selectedStampId = sid;
        stampEl.scrollIntoView({ behavior: "smooth", block: "center" });
        renderPendingStamps();
      } else {
        const target = renderedPages.find((p) => p.pageNum === Number(b.dataset.jump));
        if (target) target.el.scrollIntoView({ behavior: "smooth", block: "center" });
      }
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

// ---------- Centered Sign Modal & Real Signing Flow ----------
function showDrawer(view: "pin" | "progress") {
  modalPinView.classList.toggle("hidden", view !== "pin");
  modalProgressView.classList.toggle("hidden", view !== "progress");
  signModal.classList.remove("hidden");
}
function setPinVisible(visible: boolean) {
  drawerPinInput.type = visible ? "text" : "password";
  pinEyeOpen.classList.toggle("hidden", visible);
  pinEyeOff.classList.toggle("hidden", !visible);
  togglePinVisBtn.title = visible ? "Ocultar PIN" : "Mostrar PIN";
}

function closeDrawer() {
  signModal.classList.add("hidden");
  reasonMenu.classList.add("hidden");
  setPinVisible(false);
}

function openPinDrawer() {
  if (signCta.disabled) return;
  const signer = getActiveSigner();
  if (!signer) return;
  modalDocName.textContent = docFileName.textContent || "documento";
  drawerSignerName.textContent = signer.display_name;
  drawerSignerId.textContent = signer.cedula ?? signer.token_label;
  if (loadedFileKind === "pdf") {
    drawerPosSummary.textContent =
      pendingStamps.length === 0
        ? "Sin firma visible (oculta)"
        : `${pendingStamps.length} ${pendingStamps.length === 1 ? "firma visible en página" : "firmas visibles en página"}`;
  } else if (loadedFileKind === "docx") {
    drawerPosSummary.textContent =
      docxFloatingStamp !== null
        ? "1 sello visual en documento Word"
        : "Firma nativa oculta (OOXML)";
  } else {
    drawerPosSummary.textContent = loadedFormatLabel;
  }
  drawerPinInput.value = "";
  setPinVisible(false);
  pinError.classList.add("hidden");
  showDrawer("pin");
  // Auto-focus Razón field when modal opens (Tab moves straight to PIN)
  setTimeout(() => reasonField.focus(), 60);
}

function openValidationModal() {
  validationDocName.textContent = docFileName.textContent || "documento.pdf";

  const allValid = existingSignatures.length > 0 && existingSignatures.every((s) => s.is_valid_overall);
  const allValidOrAtv =
    existingSignatures.length > 0 &&
    existingSignatures.every((s) => s.is_valid_overall || (s.integrity_ok && s.cert_valid && s.is_hacienda_atv));
  validationOverallBadge.className = allValid
    ? "text-[11px] font-semibold px-2.5 py-1 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200/80"
    : allValidOrAtv
      ? "text-[11px] font-semibold px-2.5 py-1 rounded-full bg-slate-100 text-slate-700 border border-slate-200"
      : "text-[11px] font-semibold px-2.5 py-1 rounded-full bg-rose-50 text-rose-600 border border-rose-200/80";
  validationOverallBadge.textContent =
    existingSignatures.length === 0
      ? "Sin firmas"
      : allValid
        ? existingSignatures.length === 1
          ? "Firma válida"
          : `${existingSignatures.length} firmas válidas`
        : allValidOrAtv
          ? "Firma ATV (Hacienda)"
          : "Requiere revisión";

  const checkRow = (state: "ok" | "fail" | "neutral", label: string, detail: string) => {
    const iconCls =
      state === "ok"
        ? "bg-emerald-600 text-white"
        : state === "neutral"
          ? "bg-slate-200 text-slate-600"
          : "bg-rose-600 text-white";
    const iconChar = state === "ok" ? "✓" : state === "neutral" ? "i" : "!";
    return `
    <div class="flex items-start gap-3 py-2 border-b border-slate-100 last:border-b-0">
      <span class="w-5 h-5 rounded-full shrink-0 mt-0.5 flex items-center justify-center text-[11px] font-bold ${iconCls}">${iconChar}</span>
      <div class="min-w-0 leading-snug">
        <div class="text-xs font-semibold text-slate-900">${label}</div>
        <div class="text-[11px] text-slate-500 mt-0.5">${escapeHtml(detail)}</div>
      </div>
    </div>`;
  };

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
              : s.integrity_ok && s.cert_valid && s.is_hacienda_atv
                ? "bg-slate-100 border-slate-200 text-slate-700"
                : "bg-rose-50 border-rose-200 text-rose-600"
          }">${escapeHtml(s.pades_level)}</span>
        </div>
        <div class="px-4 py-1.5">
          ${checkRow(
            s.integrity_ok ? "ok" : "fail",
            "Integridad del documento",
            s.integrity_ok
              ? "El documento no ha sido modificado después de la firma."
              : "Se detectaron alteraciones o problemas de integridad."
          )}
          ${checkRow(
            s.cert_valid ? "ok" : "fail",
            "Vigencia del certificado",
            s.cert_valid
              ? "El certificado estaba vigente al momento de firmar."
              : "El certificado se encontraba vencido o no válido."
          )}
          ${checkRow(
            s.chain_trusted ? "ok" : s.is_hacienda_atv ? "neutral" : "fail",
            "Cadena de confianza (BCCR)",
            s.chain_trusted
              ? `Verificado bajo ${s.trust_anchor ?? "CA Raíz Nacional - Costa Rica"}.`
              : s.is_hacienda_atv
                ? "Llave criptográfica emitida por el Ministerio de Hacienda (DGT / ATV), externa a la jerarquía BCCR."
                : "No se pudo verificar la cadena hasta la CA Raíz Nacional del BCCR."
          )}
          ${checkRow(
            s.timestamp_ok ? "ok" : "neutral",
            "Fecha oficial de la firma",
            s.timestamp_ok
              ? "Estampa de tiempo oficial verificada (BCCR / SINPE)."
              : "No incluye estampa de tiempo TSA (opcional en XML/EPES)."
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

function closeSigPopover() {
  sigPopover.classList.remove("open");
}

function openSigPopover(sig: ExistingSignature, anchorRect: DOMRect) {
  const miniCheck = (ok: boolean, label: string) => `
    <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10.5px] font-medium ${
      ok ? "bg-emerald-50 text-emerald-700 border border-emerald-200/80" : "bg-rose-50 text-rose-600 border border-rose-200/80"
    }">${ok ? "✓" : "!"} ${label}</span>`;

  sigPopoverContent.innerHTML = `
    <div class="flex items-start justify-between gap-2 pr-2">
      <div class="min-w-0">
        <div class="text-xs font-bold text-slate-900 truncate">${escapeHtml(sig.signer_name ?? sig.field_name)}</div>
        ${sig.signer_id ? `<div class="text-[11px] font-mono text-slate-500 mt-0.5">${escapeHtml(sig.signer_id)}</div>` : ""}
      </div>
      <span class="shrink-0 text-[10px] font-semibold px-2 py-0.5 rounded-full ${
        sig.is_valid_overall
          ? "bg-emerald-50 text-emerald-700 border border-emerald-200/80"
          : "bg-rose-50 text-rose-600 border border-rose-200/80"
      }">${escapeHtml(sig.status)}</span>
    </div>

    <div class="rounded-[10px] border border-slate-100 bg-slate-50/90 px-3 py-2 space-y-1.5 text-[11px]">
      <div class="flex justify-between gap-2"><span class="text-slate-500">Fecha</span><span class="font-mono text-slate-800 text-right">${escapeHtml(sig.signing_time ?? "Fecha certificada")}</span></div>
      <div class="flex justify-between gap-2"><span class="text-slate-500">Estándar</span><span class="font-mono font-semibold text-slate-800">${escapeHtml(sig.pades_level)}</span></div>
      ${sig.reason ? `<div class="flex justify-between gap-2"><span class="text-slate-500 shrink-0">Razón</span><span class="text-slate-800 text-right truncate" title="${escapeHtml(sig.reason)}">${escapeHtml(sig.reason)}</span></div>` : ""}
      ${sig.trust_anchor ? `<div class="flex justify-between gap-2"><span class="text-slate-500 shrink-0">Emisor raíz</span><span class="text-slate-700 text-right truncate">${escapeHtml(sig.trust_anchor)}</span></div>` : ""}
    </div>

    <div class="flex flex-wrap gap-1.5">
      ${miniCheck(sig.integrity_ok, "Integridad")}
      ${miniCheck(sig.cert_valid, "Vigencia")}
      ${miniCheck(sig.chain_trusted, "Cadena BCCR")}
      ${miniCheck(sig.timestamp_ok, "Estampa")}
    </div>

    <div class="pt-1 border-t border-slate-100 flex justify-end">
      <button id="sigPopoverFullBtn" type="button" class="text-[11px] font-semibold text-slate-700 hover:text-slate-950 underline underline-offset-2 cursor-pointer">Ver validación completa ›</button>
    </div>`;

  document.getElementById("sigPopoverFullBtn")?.addEventListener("click", () => {
    closeSigPopover();
    openValidationModal();
  });

  // Measure actual popover size off-opacity, then clamp cleanly inside the viewport (flip up/down)
  sigPopover.classList.remove("open");
  sigPopover.style.left = "0px";
  sigPopover.style.top = "0px";
  const popW = sigPopover.offsetWidth || 320;
  const popH = sigPopover.offsetHeight || 220;
  const margin = 12;
  const gap = 10;

  const vw = window.innerWidth;
  const vh = window.innerHeight;

  // Prefer below the stamp; if not enough room below, flip cleanly above the stamp
  const spaceBelow = vh - anchorRect.bottom - margin;
  const spaceAbove = anchorRect.top - margin;
  let top: number;
  let originY: string;

  if (spaceBelow >= popH + gap || spaceBelow >= spaceAbove) {
    top = Math.min(vh - popH - margin, anchorRect.bottom + gap);
    originY = "top";
  } else {
    top = Math.max(margin, anchorRect.top - popH - gap);
    originY = "bottom";
  }

  // Center horizontally on the stamp, clamped strictly within [margin, vw - popW - margin]
  const stampCenterX = anchorRect.left + anchorRect.width / 2;
  const left = Math.max(margin, Math.min(vw - popW - margin, stampCenterX - popW / 2));
  const originX = `${Math.max(12, Math.min(popW - 12, stampCenterX - left))}px`;

  sigPopover.style.left = `${Math.round(left)}px`;
  sigPopover.style.top = `${Math.round(top)}px`;
  sigPopover.style.transformOrigin = `${originX} ${originY}`;

  requestAnimationFrame(() => sigPopover.classList.add("open"));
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

  // Ask where to save BEFORE touching the smart card (defaults to opened folder + filename, GAUDI-style)
  const outputPath = await invoke<string | null>("pick_save_pdf_path", {
    defaultPath: loadedPdfPath,
  });
  if (!outputPath) {
    // User cancelled Save dialog — keep modal open, PIN untouched
    return;
  }

  showDrawer("progress");

  const steps =
    loadedFileKind === "pdf"
      ? [
          { title: "Firma en tarjeta inteligente", sub: "PKCS#11 · RSA-SHA256" },
          { title: "Estampa de tiempo oficial", sub: "Conexión BCCR (SINPE)" },
          { title: "Datos de revocación (/DSS)", sub: "Cadenas CA y CRLs" },
          { title: "Sello de archivo PAdES-B-LTA", sub: "DocTimeStamp RFC 3161" },
        ]
      : [
          { title: "Firma en tarjeta inteligente", sub: "PKCS#11 · RSA-SHA256" },
          { title: "Estampa de tiempo oficial", sub: "Conexión BCCR (SINPE)" },
          { title: "Certificados y revocación LTV", sub: "Cadenas CA y CRLs" },
          { title: `Empaquetado ${loadedFormatLabel}`, sub: "ArchiveTimeStamp RFC 3161" },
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

  // Convert CSS stamp coordinates + smart-fit * scale -> PDF bottom-left points
  const cleanReason = sanitizeReason(reasonField.value);
  const smartPdf = computePdfStampSizePt(signer.cn, cleanReason);
  const smartDocx = computeDocxStampSizeCss(signer.cn, cleanReason);
  const isInvisible =
    loadedFileKind === "pdf"
      ? pendingStamps.length === 0
      : loadedFileKind === "docx"
        ? docxFloatingStamp === null
        : true;
  const placements: StampPlacementInput[] =
    loadedFileKind !== "pdf" || isInvisible
      ? []
      : pendingStamps.map((st) => {
          const pm = renderedPages.find((p) => p.pageNum === st.page)!;
          const scaleX = pm.pdfWidthPt / pm.cssWidth;
          const scaleY = pm.pdfHeightPt / pm.cssHeight;
          const wPt = Math.round(smartPdf.w * st.scale * 10) / 10;
          const hPt = Math.round(smartPdf.h * st.scale * 10) / 10;
          const pdfX = Math.max(4, st.x * scaleX);
          const pdfTopY = st.y * scaleY;
          const pdfBottomY = Math.max(4, pm.pdfHeightPt - pdfTopY - hPt);
          return { page: st.page, x: pdfX, y: pdfBottomY, width_pt: wPt, height_pt: hPt };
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
        output_path: outputPath,
        pin,
        slot_index: signer.slot_index,
        pkcs11_path: signer.pkcs11_path,
        reason: cleanReason || null,
        invisible: isInvisible,
        placements,
        docx_visual:
          loadedFileKind === "docx" && docxFloatingStamp
            ? {
                // Convert CSS 96dpi px -> Word 72pt/in points (factor 0.75)
                x_pt: Math.round(docxFloatingStamp.xCss * 0.75 * 10) / 10,
                y_pt: Math.round(docxFloatingStamp.yCss * 0.75 * 10) / 10,
                width_pt: Math.round(smartDocx.w * docxFloatingStamp.scale * 0.75 * 10) / 10,
                height_pt: Math.round(smartDocx.h * docxFloatingStamp.scale * 0.75 * 10) / 10,
                anchor_paragraph_index: docxFloatingStamp.anchorParagraphIndex,
                stamp_png_base64: renderCrispDocxStampPngBase64(
                  signer.cn,
                  formatNowCR(),
                  cleanReason
                ),
              }
            : null,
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
      doneText.innerHTML = `<strong>Documento firmado con éxito</strong> · ${countTxt}`;
      requestAnimationFrame(() => doneBannerWrap.classList.add("open"));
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
document.getElementById("brandHomeBtn")!.addEventListener("click", () => {
  invoke("open_website");
});
openPdfBtn.addEventListener("click", openPdfDialog);
dropzoneBtn.addEventListener("click", openPdfDialog);
gutterRetryBtn.addEventListener("click", refreshHealth);
recoveryRetryBtn.addEventListener("click", refreshHealth);
sigCountPill.addEventListener("click", openSignaturesDrawer);
signCta.addEventListener("click", openPinDrawer);
signModalBackdrop.addEventListener("click", closeDrawer);
document.getElementById("closePinBtn")!.addEventListener("click", closeDrawer);
document.getElementById("cancelPinBtn")!.addEventListener("click", closeDrawer);
document.getElementById("confirmPinBtn")!.addEventListener("click", submitPin);
togglePinVisBtn.addEventListener("click", () => {
  setPinVisible(drawerPinInput.type === "password");
  drawerPinInput.focus();
});
drawerPinInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") submitPin();
});

validateSigsBtn.addEventListener("click", openValidationModal);
document.getElementById("closeDoneBannerBtn")!.addEventListener("click", () => {
  doneBannerWrap.classList.remove("open");
});
validationBackdrop.addEventListener("click", closeValidationModal);
closeValidationBtn.addEventListener("click", closeValidationModal);
closeValidationFooterBtn.addEventListener("click", closeValidationModal);
closeSigPopoverBtn.addEventListener("click", closeSigPopover);
pdfScrollViewport.addEventListener("scroll", closeSigPopover, { passive: true });
revealFolderBtn.addEventListener("click", () => {
  if (lastSignedPath) invoke("reveal_in_explorer", { path: lastSignedPath });
});
openSignedBtn.addEventListener("click", () => {
  if (lastSignedPath) invoke("open_in_default_viewer", { path: lastSignedPath });
});

clearStampsBtn.addEventListener("click", () => {
  if (loadedFileKind === "pdf" && pendingStamps.length > 0) {
    pushUndoSnapshot();
    pendingStamps = [];
    selectedStampId = null;
    renderPendingStamps();
  } else if (loadedFileKind === "docx" && docxFloatingStamp !== null) {
    docxFloatingStamp = null;
    renderDocxVisualStamp();
  }
});

addStampModeBtn.addEventListener("click", () => {
  if (!stampMode && loadedFileKind === "docx" && existingSignatures.length > 0 && !docxWarnConfirmed) {
    docxWarnModal.classList.remove("hidden");
    return;
  }
  setStampMode(!stampMode);
});

function closeDocxWarnModal() {
  docxWarnModal.classList.add("hidden");
}
docxWarnBackdrop.addEventListener("click", closeDocxWarnModal);
docxWarnCancelBtn.addEventListener("click", closeDocxWarnModal);
docxWarnContinueBtn.addEventListener("click", () => {
  docxWarnConfirmed = true;
  closeDocxWarnModal();
  setStampMode(true);
});

zoomOutBtn.addEventListener("click", () => setZoom(zoomLevel - 0.15, true));
zoomInBtn.addEventListener("click", () => setZoom(zoomLevel + 0.15, true));
zoomResetBtn.addEventListener("click", () => setZoom(1.0, true));

window.addEventListener(
  "wheel",
  (e) => {
    if (!e.ctrlKey || (!currentPdfDoc && loadedFileKind !== "docx")) return;
    e.preventDefault();
    const delta = e.deltaY < 0 ? 0.1 : -0.1;
    setZoom(zoomLevel + delta, false);
  },
  { passive: false }
);

signerPickerBtn.addEventListener("click", () => {
  if ((health?.signers.length ?? 0) <= 1) return;
  certInfoPopover.classList.add("hidden");
  const open = signerMenu.classList.toggle("hidden") === false;
  signerPickerBtn.setAttribute("aria-expanded", String(open));
});

signerInfoBtn.addEventListener("click", (e) => {
  e.stopPropagation();
  signerMenu.classList.add("hidden");
  certInfoPopover.classList.toggle("hidden");
});

document.addEventListener("click", (e) => {
  if (!signerPickerWrap.contains(e.target as Node)) {
    signerMenu.classList.add("hidden");
    certInfoPopover.classList.add("hidden");
  }
  if (!reasonComboWrap.contains(e.target as Node)) reasonMenu.classList.add("hidden");
  if (sigPopover.classList.contains("open") && !sigPopover.contains(e.target as Node)) {
    closeSigPopover();
  }
});

document.addEventListener("keydown", (e) => {
  const inInput = ["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName ?? "");
  if (!inInput && e.ctrlKey && currentPdfDoc) {
    const key = e.key.toLowerCase();
    if (key === "z" && !e.shiftKey) {
      e.preventDefault();
      undoStamps();
      return;
    } else if (key === "y" || (key === "z" && e.shiftKey)) {
      e.preventDefault();
      redoStamps();
      return;
    }
  }
  if (e.ctrlKey && currentPdfDoc) {
    if (e.key === "+" || e.key === "=") {
      e.preventDefault();
      setZoom(zoomLevel + 0.15, true);
      return;
    } else if (e.key === "-") {
      e.preventDefault();
      setZoom(zoomLevel - 0.15, true);
      return;
    } else if (e.key === "0") {
      e.preventDefault();
      setZoom(1.0, true);
      return;
    }
  }
  if (e.key === "Escape") {
    closeDrawer();
    closeValidationModal();
    closeDocxWarnModal();
    closeSigPopover();
    signerMenu.classList.add("hidden");
    certInfoPopover.classList.add("hidden");
    reasonMenu.classList.add("hidden");
    if (stampMode) {
      setStampMode(false);
    }
    if (selectedStampId !== null) {
      selectedStampId = null;
      renderPendingStamps();
    }
  } else if (!inInput && (e.key === "Delete" || e.key === "Backspace") && selectedStampId !== null) {
    e.preventDefault();
    pushUndoSnapshot();
    pendingStamps = pendingStamps.filter((p) => p.id !== selectedStampId);
    selectedStampId = null;
    renderPendingStamps();
  }
});

// Tauri native drag-and-drop ANY file onto window (and bring app window to foreground)
listen<{ paths: string[] }>("tauri://drag-drop", (event) => {
  const first = event.payload.paths?.[0];
  if (first) {
    void invoke("focus_main_window");
    openPdfByPath(first);
  }
});

// Startup: check health + silent auto-poll every 5s + instant online/offline Wi-Fi listeners
refreshHealth();
window.setInterval(silentPollHealth, 5000);
window.addEventListener("online", () => void silentPollHealth());
window.addEventListener("offline", () => void silentPollHealth());
invoke<string | null>("get_initial_pdf_path").then((p) => {
  if (p) openPdfByPath(p);
});
