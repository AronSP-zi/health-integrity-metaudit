"use strict";

const PYODIDE_INDEX_URL = "https://cdn.jsdelivr.net/pyodide/v0.27.5/full/";
const PYODIDE_SCRIPT_URL = `${PYODIDE_INDEX_URL}pyodide.js`;
const PYODIDE_SCRIPT_SRI = "sha384-rm4QcPMX69sqmX2kWiJa3BF02sgdJkVyATWkw5NHAxBUAvmLXhToWZYaP2wCcyEe";

let pyodideInstance = null;
let pyodideInitPromise = null;
let rwIndexBytes = null;
let rwIndexMeta = null;
let selectedFiles = [];
let lastAuditResult = null;

async function fetchOptionalRwIndex() {
  if (rwIndexBytes) return rwIndexBytes;
  try {
    const gzUrl = new URL("./data/rw_index.json.gz", window.location.href).href;
    const resp = await fetch(gzUrl, { cache: "no-store" });
    if (!resp.ok) {
      return null;
    }
    const bytes = new Uint8Array(await resp.arrayBuffer());
    if (bytes.length > 0) {
      rwIndexBytes = bytes;
    }
    try {
      const metaUrl = new URL("./data/rw_index_meta.json", window.location.href).href;
      const metaResp = await fetch(metaUrl, { cache: "no-store" });
      if (metaResp.ok) {
        rwIndexMeta = await metaResp.json();
      }
    } catch (_) {
      // Metadatos informativos opcionales
    }
    return rwIndexBytes;
  } catch (_) {
    // Fallback seguro a la semilla offline empaquetada en el wheel
    return null;
  }
}

const el = {
  engineStatus: document.getElementById("engine-status"),
  dropzone: document.getElementById("dropzone"),
  fileInput: document.getElementById("file-input"),
  fileList: document.getElementById("file-list"),
  optLang: document.getElementById("opt-lang"),
  optAppraisal: document.getElementById("opt-appraisal"),
  optHeuristics: document.getElementById("opt-heuristics"),
  runBtn: document.getElementById("run-btn"),
  clearBtn: document.getElementById("clear-btn"),
  errorBox: document.getElementById("error-box"),
  resultsSection: document.getElementById("results-section"),
  resRunId: document.getElementById("res-run-id"),
  resDesign: document.getElementById("res-design"),
  resLang: document.getElementById("res-lang"),
  resExit: document.getElementById("res-exit"),
  resTriageBadge: document.getElementById("res-triage-badge"),
  kpiCrit: document.getElementById("kpi-crit"),
  kpiWarn: document.getElementById("kpi-warn"),
  kpiInfo: document.getElementById("kpi-info"),
  kpiNv: document.getElementById("kpi-nv"),
  dlHtmlBtn: document.getElementById("dl-html-btn"),
  dlJsonBtn: document.getElementById("dl-json-btn"),
  dlMailBtn: document.getElementById("dl-mail-btn"),
  copyCitationBtn: document.getElementById("copy-citation-btn"),
  citationText: document.getElementById("citation-text"),
  copyFeedback: document.getElementById("copy-feedback"),
  findingsTbody: document.getElementById("findings-tbody"),
  notVerifiedList: document.getElementById("not-verified-list"),
  reportFrame: document.getElementById("report-frame"),
};

function setStatus(text, kind) {
  el.engineStatus.textContent = text;
  el.engineStatus.className = `status-pill status-${kind}`;
}

function showError(message) {
  el.errorBox.textContent = message;
  el.errorBox.classList.remove("hidden");
}

function clearError() {
  el.errorBox.textContent = "";
  el.errorBox.classList.add("hidden");
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function renderSelectedFiles() {
  el.fileList.textContent = "";
  for (const file of selectedFiles) {
    const li = document.createElement("li");
    li.className = "file-chip";
    li.textContent = `${file.name} (${formatBytes(file.size)})`;
    el.fileList.appendChild(li);
  }
  const hasFiles = selectedFiles.length > 0;
  el.runBtn.disabled = !hasFiles;
  el.clearBtn.disabled = !hasFiles;
}

function loadExternalScript(src, integrity) {
  return new Promise((resolve, reject) => {
    if (typeof window.loadPyodide === "function") {
      resolve();
      return;
    }
    const script = document.createElement("script");
    script.src = src;
    script.async = true;
    script.crossOrigin = "anonymous";
    if (integrity) {
      script.integrity = integrity;
    }
    script.onload = () => resolve();
    script.onerror = () => reject(new Error("No se pudo cargar Pyodide desde jsDelivr (o falló verificación SRI)."));
    document.head.appendChild(script);
  });
}

async function resolveWheelUrls() {
  const manifestUrl = new URL("./wheels/manifest.json", window.location.href).href;
  const resp = await fetch(manifestUrl, { cache: "no-store" });
  if (!resp.ok) {
    throw new Error(`No se pudo cargar ${manifestUrl} (HTTP ${resp.status}).`);
  }
  const data = await resp.json();
  if (!data || !Array.isArray(data.wheels) || data.wheels.length === 0) {
    throw new Error("El archivo wheels/manifest.json no contiene una lista válida de paquetes .whl.");
  }
  return data.wheels
    .filter((fname) => typeof fname === "string" && fname.endsWith(".whl") && !fname.includes(".."))
    .map((fname) => new URL(`./wheels/${fname}`, window.location.href).href);
}

async function ensurePyodideReady() {
  if (pyodideInstance) return pyodideInstance;
  if (pyodideInitPromise) return pyodideInitPromise;

  pyodideInitPromise = (async () => {
    setStatus("Cargando runtime Python/WASM (Pyodide)...", "loading");
    await loadExternalScript(PYODIDE_SCRIPT_URL, PYODIDE_SCRIPT_SRI);

    const pyodide = await window.loadPyodide({ indexURL: PYODIDE_INDEX_URL });
    setStatus("Cargando módulos nativos (numpy, scipy, pillow, pyyaml, lxml, requests)...", "loading");
    await pyodide.loadPackage([
      "numpy",
      "scipy",
      "pillow",
      "pyyaml",
      "lxml",
      "requests",
      "typing-extensions",
    ]);

    setStatus("Descargando e instalando wheels locales PWA-Core...", "loading");
    const wheelUrls = await resolveWheelUrls();
    const wheelBlobs = new Map();
    for (const wheelUrl of wheelUrls) {
      const resp = await fetch(wheelUrl, { cache: "no-store" });
      if (!resp.ok) {
        throw new Error(`No se pudo descargar ${wheelUrl} (HTTP ${resp.status}).`);
      }
      const bytes = new Uint8Array(await resp.arrayBuffer());
      wheelBlobs.set(wheelUrl, bytes);
    }

    pyodide.globals.set("_WHEEL_BLOBS", wheelBlobs);
    try {
      await pyodide.runPythonAsync(`
import importlib
import io
import site
import sys
import sysconfig
import zipfile
from pathlib import Path

_target_dir = Path(sysconfig.get_path("purelib") or site.getsitepackages()[0])
_target_dir.mkdir(parents=True, exist_ok=True)
if str(_target_dir) not in sys.path:
    sys.path.insert(0, str(_target_dir))

for _wurl, _wbuf in _WHEEL_BLOBS.items():
    _raw = bytes(_wbuf.to_py())
    with zipfile.ZipFile(io.BytesIO(_raw), "r") as _zf:
        for _info in _zf.infolist():
            _name = _info.filename
            if _name.startswith("/") or ".." in Path(_name).parts:
                raise RuntimeError(f"Entrada inválida en wheel {_wurl}: {_name}")
        _zf.extractall(_target_dir)

importlib.invalidate_caches()
import health_audit
from health_audit.pwa_runner import run_pwa_audit_json
`);
    } finally {
      pyodide.globals.delete("_WHEEL_BLOBS");
    }

    setStatus("Cargando índice local de Retraction Watch (si disponible)...", "loading");
    await fetchOptionalRwIndex();

    pyodideInstance = pyodide;
    if (rwIndexBytes && rwIndexMeta && rwIndexMeta.unique_dois) {
      setStatus(
        `Motor PWA-Core (WASM) listo — Retraction Watch ${rwIndexMeta.snapshot_date || ""} (${rwIndexMeta.unique_dois} DOIs)`,
        "ready"
      );
    } else {
      setStatus("Motor PWA-Core (WASM) listo — 100 % local", "ready");
    }
    return pyodide;
  })().catch((err) => {
    pyodideInitPromise = null;
    setStatus("Error cargando motor WASM", "error");
    throw err;
  });

  return pyodideInitPromise;
}

function downloadBlob(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderAuditResult(result) {
  lastAuditResult = result;
  const manifest = result.manifest;

  el.resRunId.textContent = manifest.run_id || "—";
  el.resDesign.textContent = manifest.detected_design || "—";
  el.resLang.textContent = manifest.detected_language || "—";
  el.resExit.textContent = String(result.exit_code);

  const triage = manifest.triage_level || "REVISION_METODOLOGICA_REQUERIDA";
  el.resTriageBadge.textContent = `Triage: ${triage}`;
  const triageClass =
    triage === "LIMPIO_O_MENOR"
      ? "triage-clean"
      : triage === "ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD"
        ? "triage-high"
        : "triage-review";
  el.resTriageBadge.className = `triage-badge ${triageClass}`;

  const counts = manifest.counts_by_severity || {};
  el.kpiCrit.textContent = String(counts.CRITICO || 0);
  el.kpiWarn.textContent = String(counts.ADVERTENCIA || 0);
  el.kpiInfo.textContent = String(counts.INFORMATIVO || 0);
  el.kpiNv.textContent = String((manifest.rules_not_verified || []).length);

  el.citationText.value = result.methods_citation || "";
  el.copyFeedback.textContent = "";

  // Renderizado estricto anti-XSS usando exclusivamente textContent
  el.findingsTbody.textContent = "";
  const findings = manifest.findings || [];
  if (findings.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "muted";
    td.textContent = "No se registraron hallazgos en esta auditoría.";
    tr.appendChild(td);
    el.findingsTbody.appendChild(tr);
  } else {
    for (const f of findings) {
      const tr = document.createElement("tr");

      const tdRule = document.createElement("td");
      const codeRule = document.createElement("code");
      codeRule.textContent = f.rule_id;
      tdRule.appendChild(codeRule);
      const smallMeta = document.createElement("div");
      smallMeta.className = "muted";
      smallMeta.textContent = `${f.family} · ${f.layer}`;
      tdRule.appendChild(smallMeta);
      tr.appendChild(tdRule);

      const tdSev = document.createElement("td");
      const sevBadge = document.createElement("span");
      sevBadge.className = `badge badge-${String(f.severity || "").toLowerCase()}`;
      sevBadge.textContent = f.severity;
      tdSev.appendChild(sevBadge);
      const patBadge = document.createElement("span");
      patBadge.className = "badge badge-neutral";
      patBadge.textContent = f.pattern_class;
      tdSev.appendChild(patBadge);
      tr.appendChild(tdSev);

      const tdMat = document.createElement("td");
      const certBadge = document.createElement("span");
      certBadge.className = "badge badge-neutral";
      certBadge.textContent = `${f.certainty} · ${f.maturity}`;
      tdMat.appendChild(certBadge);
      tr.appendChild(tdMat);

      const tdLoc = document.createElement("td");
      const codeLoc = document.createElement("code");
      codeLoc.textContent = f.location;
      tdLoc.appendChild(codeLoc);
      tr.appendChild(tdLoc);

      const tdEv = document.createElement("td");
      tdEv.textContent = f.evidence;
      tr.appendChild(tdEv);

      el.findingsTbody.appendChild(tr);
    }
  }

  // Renderizado de rules_not_verified
  el.notVerifiedList.textContent = "";
  const notVerified = manifest.rules_not_verified || [];
  if (notVerified.length === 0) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "Todas las reglas aplicables fueron verificadas.";
    el.notVerifiedList.appendChild(li);
  } else {
    for (const item of notVerified) {
      const li = document.createElement("li");
      if (String(item.reason_code || "").startsWith("PWA_CORE_")) {
        li.className = "nv-desktop-only";
      }
      const codeId = document.createElement("code");
      codeId.textContent = item.rule_id;
      const strongReason = document.createElement("strong");
      strongReason.textContent = ` [${item.reason_code}] `;
      const spanDetail = document.createElement("span");
      spanDetail.textContent = item.detail;
      li.appendChild(codeId);
      li.appendChild(strongReason);
      li.appendChild(spanDetail);
      el.notVerifiedList.appendChild(li);
    }
  }

  // Previsualización aislada en iframe con atributo sandbox=""
  el.reportFrame.setAttribute("sandbox", "");
  el.reportFrame.srcdoc = result.report_html || "";

  el.resultsSection.classList.remove("hidden");
  el.resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function runLocalAudit() {
  if (selectedFiles.length === 0) return;
  clearError();
  el.runBtn.disabled = true;

  try {
    const pyodide = await ensurePyodideReady();
    setStatus("Ejecutando auditoría determinística local...", "loading");

    const fileMap = new Map();
    for (const file of selectedFiles) {
      const buf = new Uint8Array(await file.arrayBuffer());
      fileMap.set(file.name, buf);
    }

    pyodide.globals.set("_PWA_FILES", fileMap);
    pyodide.globals.set("_PWA_LANG", el.optLang.value);
    pyodide.globals.set("_PWA_APPRAISAL", el.optAppraisal.value);
    pyodide.globals.set("_PWA_HEURISTICS", Boolean(el.optHeuristics.checked));
    pyodide.globals.set("_PWA_RW_INDEX_BYTES", rwIndexBytes);

    const jsonOutput = await pyodide.runPythonAsync(`
_py_files = {str(k): bytes(v.to_py()) for k, v in _PWA_FILES.items()}
_rw_bytes = bytes(_PWA_RW_INDEX_BYTES.to_py()) if _PWA_RW_INDEX_BYTES is not None else None
run_pwa_audit_json(
    _py_files,
    lang=str(_PWA_LANG),
    appraisal_scale=str(_PWA_APPRAISAL),
    enable_heuristics=bool(_PWA_HEURISTICS),
    rw_index_bytes=_rw_bytes,
)
`);

    const parsed = JSON.parse(jsonOutput);
    renderAuditResult(parsed);
    setStatus(`Auditoría completada (run_id ${parsed.manifest.run_id})`, "ready");
  } catch (err) {
    console.error(err);
    showError(`Error ejecutando auditoría local: ${err && err.message ? err.message : String(err)}`);
    setStatus("Error en auditoría local", "error");
  } finally {
    el.runBtn.disabled = selectedFiles.length === 0;
  }
}

el.fileInput.addEventListener("change", (ev) => {
  selectedFiles = Array.from(ev.target.files || []);
  clearError();
  renderSelectedFiles();
});

el.dropzone.addEventListener("dragover", (ev) => {
  ev.preventDefault();
  el.dropzone.classList.add("dragover");
});

el.dropzone.addEventListener("dragleave", () => {
  el.dropzone.classList.remove("dragover");
});

el.dropzone.addEventListener("drop", (ev) => {
  ev.preventDefault();
  el.dropzone.classList.remove("dragover");
  if (ev.dataTransfer && ev.dataTransfer.files) {
    selectedFiles = Array.from(ev.dataTransfer.files);
    clearError();
    renderSelectedFiles();
  }
});

el.runBtn.addEventListener("click", runLocalAudit);

el.clearBtn.addEventListener("click", () => {
  selectedFiles = [];
  el.fileInput.value = "";
  lastAuditResult = null;
  clearError();
  renderSelectedFiles();
  el.resultsSection.classList.add("hidden");
  el.reportFrame.srcdoc = "";
});

el.dlHtmlBtn.addEventListener("click", () => {
  if (!lastAuditResult) return;
  const runId = lastAuditResult.manifest.run_id || "audit";
  downloadBlob(`reporte_autor_${runId}.html`, lastAuditResult.report_html, "text/html;charset=utf-8");
});

el.dlJsonBtn.addEventListener("click", () => {
  if (!lastAuditResult) return;
  const runId = lastAuditResult.manifest.run_id || "audit";
  downloadBlob(`audit_manifest_${runId}.json`, lastAuditResult.manifest_json, "application/json;charset=utf-8");
});

el.dlMailBtn.addEventListener("click", () => {
  if (!lastAuditResult) return;
  const runId = lastAuditResult.manifest.run_id || "audit";
  downloadBlob(`email_draft_${runId}.txt`, lastAuditResult.email_draft || "", "text/plain;charset=utf-8");
});

el.copyCitationBtn.addEventListener("click", async () => {
  if (!lastAuditResult || !lastAuditResult.methods_citation) return;
  try {
    await navigator.clipboard.writeText(lastAuditResult.methods_citation);
    el.copyFeedback.textContent = "Cita copiada al portapapeles.";
  } catch (_) {
    el.citationText.select();
    document.execCommand("copy");
    el.copyFeedback.textContent = "Cita seleccionada y copiada.";
  }
});

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker
      .register("./service-worker.js")
      .then((reg) => reg.update())
      .catch(() => {
        // Registro SW opcional en entornos sin HTTPS/localhost
      });
  });
}
