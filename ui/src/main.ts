import "./style.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import * as pdfjsLib from "pdfjs-dist";
import pdfWorkerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";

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
let activeSignerKey: string | null = null;
let loadedPdfPath: string | null = null;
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
const topPageIndicator = document.getElementById("topPageIndicator") as HTMLSpanElement;
const zoomOutBtn = document.getElementById("zoomOutBtn") as HTMLButtonElement;
const zoomResetBtn = document.getElementById("zoomResetBtn") as HTMLButtonElement;
const zoomInBtn = document.getElementById("zoomInBtn") as HTMLButtonElement;
const sigCountPill = document.getElementById("sigCountPill") as HTMLButtonElement;
const sigCountText = document.getElementById("sigCountText") as HTMLSpanElement;

const signerPickerWrap = document.getElementById("signerPickerWrap") as HTMLDivElement;
const signerPickerBtn = document.getElementById("signerPickerBtn") as HTMLButtonElement;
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

const reasonComboWrap = document.getElementById("reasonComboWrap") as HTMLDivElement;
const reasonField = document.getElementById("reasonField") as HTMLInputElement;
const clearReasonBtn = document.getElementById("clearReasonBtn") as HTMLButtonElement;
const reasonDropBtn = document.getElementById("reasonDropBtn") as HTMLButtonElement;
const reasonMenu = document.getElementById("reasonMenu") as HTMLDivElement;
const reasonOptions = document.getElementById("reasonOptions") as HTMLDivElement;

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

    await sleep(140);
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

function renderSignerUI() {
  const cur = getActiveSigner();
  const signers = health?.signers ?? [];
  const multiple = signers.length > 1;

  if (!cur) {
    signerBtnName.textContent = "Sin tarjeta";
    signerChevron.classList.add("hidden");
    signerPickerBtn.disabled = true;
    signerPickerBtn.classList.remove("cursor-pointer");
    signerPickerBtn.classList.add("cursor-default");
    return;
  }

  signerBtnName.textContent = cur.display_name;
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
        return `
          <button data-signer-key="${escapeHtml(key)}" class="signer-opt focus-ring w-full text-left px-3 py-2.5 rounded-[10px] flex items-center justify-between gap-2 transition cursor-pointer ${isCur ? "border-l-[3px]" : "hover:bg-slate-100"}" style="${isCur ? "background: var(--navy-soft); border-left-color: var(--navy);" : ""}">
            <div class="min-w-0">
              <div class="text-xs font-semibold truncate text-slate-900">${escapeHtml(s.display_name)}</div>
              <div class="text-[11px] font-mono text-slate-500 truncate">${escapeHtml(s.cedula ?? s.token_label)} · ${escapeHtml(s.driver_name)}</div>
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

async function loadOpenedPdf(opened: OpenedPdfResponse) {
  loadedPdfPath = opened.path;
  existingSignatures = opened.existing_signatures;
  pendingStamps = [];
  undoStack = [];
  redoStack = [];
  selectedStampId = null;
  doneBannerWrap.classList.remove("open");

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

  currentPdfDoc = pdfDoc;
  zoomLevel = 1.0;
  const safeAvail = pdfScrollViewport.clientWidth >= 1024
    ? pdfScrollViewport.clientWidth - 432
    : pdfScrollViewport.clientWidth - 96;
  basePageWidth = Math.min(840, Math.max(460, safeAvail));
  zoomResetBtn.textContent = "100%";
  setStampMode(false);
  await renderPdfPages();
}

function setZoom(nextZoom: number, immediate = false) {
  if (!currentPdfDoc) return;
  const clamped = Math.round(Math.max(0.5, Math.min(2.5, nextZoom)) * 100) / 100;
  if (clamped === zoomLevel) return;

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

    const ghost = document.createElement("div");
    ghost.className = "page-ghost hidden absolute pointer-events-none opacity-55 border border-dashed rounded-[2px]";
    ghost.style.width = `${Math.round(185 * scale)}px`;
    ghost.style.height = `${Math.round(34 * scale)}px`;
    ghost.style.borderColor = "var(--navy)";
    ghost.style.background = "var(--navy-soft)";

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
    const stampCssW = 185 * scale;
    const stampCssH = 38 * scale;

    pageEl.addEventListener("mousemove", (e) => {
      if (!stampMode || (e.target as HTMLElement).closest(".pending-stamp-node")) {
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
      if (!stampMode || (e.target as HTMLElement).closest(".pending-stamp-node")) return;
      pushUndoSnapshot();
      const r = pageEl.getBoundingClientRect();
      const x = Math.max(8, Math.min(r.width - stampCssW - 8, e.clientX - r.left - stampCssW / 2));
      const y = Math.max(8, Math.min(r.height - stampCssH - 8, e.clientY - r.top - stampCssH / 2));
      const id = nextStampId++;
      pendingStamps.push({ id, page: pageNum, x: Math.round(x), y: Math.round(y) });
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

// ---------- Pending Stamps (Single-Select Emerald Dotted Box + Drag + Delete) ----------
function renderPendingStamps() {
  document.querySelectorAll(".pending-stamp-node").forEach((n) => n.remove());
  const signer = getActiveSigner();
  const cn = signer?.cn ?? "FIRMA DIGITAL";
  const reason = sanitizeReason(reasonField.value);
  const dateStr = formatNowCR();

  pendingStamps.forEach((st, idx) => {
      const pageMeta = renderedPages.find((p) => p.pageNum === st.page);
      if (!pageMeta) return;

      const scale = pageMeta.cssWidth / pageMeta.pdfWidthPt;
      const stampW = Math.round(185 * scale);
      const stampH = Math.round((reason ? 42 : 34) * scale);
      const isSelected = st.id === selectedStampId;

      const el = document.createElement("div");
      el.className = "pending-stamp-node absolute group cursor-grab active:cursor-grabbing z-10 outline-none";
      el.dataset.stampId = String(st.id);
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
          <button data-del="${st.id}" title="Eliminar esta firma (Supr)" class="delete-stamp-btn absolute -top-2 -right-2 w-5 h-5 rounded-full bg-red-600 hover:bg-red-700 text-white text-[10px] font-bold flex items-center justify-center shadow cursor-pointer transition">✕</button>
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

  signCta.disabled = !ready || !hasDoc;
  signCta.classList.toggle("opacity-40", signCta.disabled);
  signCta.classList.toggle("cursor-not-allowed", signCta.disabled);
}

function setStampMode(active: boolean) {
  stampMode = active;
  addStampModeBtn.setAttribute("aria-pressed", String(stampMode));
  addStampModeLabel.textContent = stampMode ? "Agregando sello…" : "Agregar sello de firma en página";
  addStampModeBtn.style.borderColor = stampMode ? "var(--navy)" : "";
  addStampModeBtn.style.background = stampMode ? "var(--navy-soft)" : "";
  addStampModeBtn.style.color = stampMode ? "var(--navy)" : "";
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
function closeDrawer() {
  signModal.classList.add("hidden");
  reasonMenu.classList.add("hidden");
}

function openPinDrawer() {
  if (signCta.disabled) return;
  const signer = getActiveSigner();
  if (!signer) return;
  modalDocName.textContent = docFileName.textContent || "documento.pdf";
  drawerSignerName.textContent = signer.display_name;
  drawerSignerId.textContent = signer.cedula ?? signer.token_label;
  drawerPosSummary.textContent =
    pendingStamps.length === 0
      ? "Sin firma visible (oculta)"
      : `${pendingStamps.length} ${pendingStamps.length === 1 ? "firma visible en página" : "firmas visibles en página"}`;
  drawerPinInput.value = "";
  pinError.classList.add("hidden");
  showDrawer("pin");
  // Auto-focus Razón field when modal opens (Tab moves straight to PIN)
  setTimeout(() => reasonField.focus(), 60);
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

function closeSigPopover() {
  sigPopover.classList.remove("open");
}

function openSigPopover(sig: ExistingSignature, anchorRect: DOMRect) {
  const miniCheck = (ok: boolean, label: string) => `
    <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10.5px] font-medium ${
      ok ? "bg-emerald-50 text-emerald-700 border border-emerald-200/80" : "bg-amber-50 text-amber-700 border border-amber-200/80"
    }">${ok ? "✓" : "!"} ${label}</span>`;

  sigPopoverContent.innerHTML = `
    <div class="flex items-start justify-between gap-2 pr-2">
      <div class="min-w-0">
        <div class="text-xs font-bold text-slate-900 truncate">${escapeHtml(sig.signer_name ?? sig.field_name)}</div>
        ${sig.signer_id ? `<div class="text-[11px] font-mono text-slate-500 mt-0.5">${escapeHtml(sig.signer_id)}</div>` : ""}
      </div>
      <span class="shrink-0 text-[10px] font-semibold px-2 py-0.5 rounded-full ${
        sig.is_valid_overall
          ? "bg-emerald-500/15 text-emerald-700"
          : "bg-amber-500/15 text-amber-700"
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
  const isInvisible = pendingStamps.length === 0;
  const placements: StampPlacementInput[] = isInvisible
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
        output_path: outputPath,
        pin,
        slot_index: signer.slot_index,
        pkcs11_path: signer.pkcs11_path,
        reason: cleanReason || null,
        invisible: isInvisible,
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

addStampModeBtn.addEventListener("click", () => {
  setStampMode(!stampMode);
});

zoomOutBtn.addEventListener("click", () => setZoom(zoomLevel - 0.15, true));
zoomInBtn.addEventListener("click", () => setZoom(zoomLevel + 0.15, true));
zoomResetBtn.addEventListener("click", () => setZoom(1.0, true));

window.addEventListener(
  "wheel",
  (e) => {
    if (!e.ctrlKey || !currentPdfDoc) return;
    e.preventDefault();
    const delta = e.deltaY < 0 ? 0.1 : -0.1;
    setZoom(zoomLevel + delta, false);
  },
  { passive: false }
);

signerPickerBtn.addEventListener("click", () => {
  if ((health?.signers.length ?? 0) <= 1) return;
  const open = signerMenu.classList.toggle("hidden") === false;
  signerPickerBtn.setAttribute("aria-expanded", String(open));
});

document.addEventListener("click", (e) => {
  if (!signerPickerWrap.contains(e.target as Node)) signerMenu.classList.add("hidden");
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
    closeSigPopover();
    signerMenu.classList.add("hidden");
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

// Tauri native drag-and-drop PDF onto window
listen<{ paths: string[] }>("tauri://drag-drop", (event) => {
  const pdf = event.payload.paths?.find((p) => p.toLowerCase().endsWith(".pdf"));
  if (pdf) openPdfByPath(pdf);
});

// Startup: check health + silent auto-poll every 5s + instant online/offline Wi-Fi listeners
refreshHealth();
window.setInterval(silentPollHealth, 5000);
window.addEventListener("online", () => void silentPollHealth());
window.addEventListener("offline", () => void silentPollHealth());
invoke<string | null>("get_initial_pdf_path").then((p) => {
  if (p) openPdfByPath(p);
});
