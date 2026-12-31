#!/usr/bin/env python3
"""Analizador determinista de contexto de citación post-retractación (sin LLM).

Reutiliza los PDFs y manifiestos `audit_manifest.json` generados por `health-audit` (v1.0.0)
que contienen hallazgos bibliográficos `REF-02a` o `REF-02b`, localiza cada mención en el cuerpo
del artículo (antes de `References`) en formato numérico (`[26]`, `[24–27]`, `(26)`, superíndices)
y autor-año (`Lesné et al., 2006`), clasifica determinísticamente el contexto y exporta CSV + XLSX.
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pymupdf
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

# Importar helpers de lectura/parseo sin modificar src/
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from health_audit.checks.references import parse_references  # noqa: E402
from health_audit.ingest.anonymizer import strip_diacritics  # noqa: E402
from health_audit.ingest.loader import split_sections  # noqa: E402

_CONTACT_EMAIL = os.environ.get("AUDIT_API_EMAIL", "research-integrity@example.org")
UA = f"HealthIntegrityMetaudit-ZombieContext/1.0 (mailto:{_CONTACT_EMAIL})"

# Reglas deterministas exactas de clasificación de contexto
RE_RETRACT_ACK = re.compile(
    r"\b(?:retract\w*|withdrawn|retractad[oa]s?|retirad[oa]s?|expression\s+of\s+concern)\b",
    re.IGNORECASE,
)
RE_CRITIQUE_OR_ERROR = re.compile(
    r"\b(?:fraud\w*|fabricat\w*|falsif\w*|misconduct|discredit\w*|flawed|debunked|"
    r"controvers\w*|failed\s+to\s+replicate|error\w*|cuestionad[oa]s?|manipul\w*)\b",
    re.IGNORECASE,
)

# Encabezados de sección canónica en el cuerpo del manuscrito
SECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Abstract", re.compile(r"^(?:\d+\.?\s+)?(?:abstract|summary|resumen)\b", re.IGNORECASE)),
    ("Introduction", re.compile(r"^(?:\d+\.?\s+)?(?:introduction|background|introducci[oó]n)\b", re.IGNORECASE)),
    (
        "Methods",
        re.compile(
            r"^(?:\d+\.?\s+)?(?:materials?\s+and\s+methods?|methods?|methodology|"
            r"experimental(?:\s+procedures?)?|patients?\s+and\s+methods?|study\s+design|m[eé]todos)\b",
            re.IGNORECASE,
        ),
    ),
    ("Results", re.compile(r"^(?:\d+\.?\s+)?(?:results?(?:\s+and\s+discussion)?|findings|resultados)\b", re.IGNORECASE)),
    (
        "Discussion",
        re.compile(
            r"^(?:\d+\.?\s+)?(?:discussion|conclusions?|concluding\s+remarks|discusi[oó]n|conclusiones?)\b",
            re.IGNORECASE,
        ),
    ),
]

CSV_COLUMNS = [
    "pdf_file",
    "citing_doi",
    "citing_year",
    "journal",
    "retracted_ref_index",
    "retracted_doi",
    "retraction_date",
    "section",
    "mentions_in_body",
    "context_class",
    "impacto_potencial",
    "verbatim_context",
    "observacion_automatica",
    "revision_humana",
]


@dataclass
class CorpusItem:
    pdf_path: Path
    manifest_path: Path
    source_batch: str


def discover_corpus(search_specs: list[tuple[str, Path, str]]) -> list[CorpusItem]:
    """Descubre pares (PDF, audit_manifest.json) con hallazgos REF-02a/b citados a partir de rutas pasadas por CLI."""
    items: list[CorpusItem] = []
    seen_pdfs: set[str] = set()

    for pattern, pdf_dir, batch_label in search_specs:
        if not pdf_dir.is_dir():
            continue
        pdf_files = sorted(pdf_dir.glob("*.pdf"))
        for mp_str in sorted(glob.glob(pattern, recursive=True)):
            mp = Path(mp_str)
            try:
                manifest = json.loads(mp.read_text(encoding="utf-8"))
            except Exception:
                continue
            ref02_cited = [
                f
                for f in manifest.get("findings", [])
                if f.get("rule_id") in ("REF-02a", "REF-02b")
                and "(DOI propio:" not in str(f.get("location", ""))
            ]
            if not ref02_cited:
                continue

            # Resolver PDF correspondiente mediante input_files_sha256_pre o nombre de carpeta
            matched_pdf: Path | None = None
            pre_keys = list((manifest.get("input_files_sha256_pre") or {}).keys())
            for k in pre_keys:
                cand = pdf_dir / Path(k).name
                if cand.is_file():
                    matched_pdf = cand
                    break
            if matched_pdf is None:
                case_dir_name = mp.parent.parent.name
                case_stem = re.sub(r"_(?:online|offline)$", "", case_dir_name)
                for pf in pdf_files:
                    if pf.stem == case_stem or pf.stem.startswith(case_stem + "_"):
                        matched_pdf = pf
                        break
            if matched_pdf is None or matched_pdf.name in seen_pdfs:
                continue
            seen_pdfs.add(matched_pdf.name)
            items.append(CorpusItem(pdf_path=matched_pdf, manifest_path=mp, source_batch=batch_label))

    items.sort(key=lambda x: (x.source_batch, x.pdf_path.name))
    return items


def fetch_crossref_meta(doi: str, cache: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Consulta opcional determinista (con caché) a Crossref para journal/año/autor/fecha de retractación."""
    key = doi.strip().lower()
    if not key:
        return {}
    if key in cache:
        return cache[key]
    url = f"https://api.crossref.org/works/{urllib.parse.quote(doi.strip(), safe='')}"
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status == 200:
                msg = json.loads(resp.read().decode("utf-8")).get("message", {})
                cache[key] = msg
                return msg
    except Exception:
        pass
    cache[key] = {}
    return {}


def extract_citing_metadata(pdf_path: Path, full_text: str, cr_cache: dict[str, dict[str, Any]]) -> tuple[str, str, str]:
    """Extrae (citing_doi, citing_year, journal) del PDF y Crossref."""
    head = full_text[:4500]
    head_clean = re.sub(r"[\u200b\u200c\u200d\ufeff]", "", head)
    doi_m = re.search(r"\b(10\.\d{4,9}/[-._;()/:A-Za-z0-9]+)\b", head_clean)
    citing_doi = doi_m.group(1).rstrip(".,;:") if doi_m else ""

    journal = ""
    citing_year = ""

    if citing_doi:
        msg = fetch_crossref_meta(citing_doi, cr_cache)
        containers = msg.get("container-title") or []
        if containers:
            journal = str(containers[0]).strip()
        for k in ("published-print", "published-online", "issued", "created"):
            parts = (msg.get(k) or {}).get("date-parts") or []
            if parts and parts[0]:
                citing_year = str(parts[0][0])
                break

    if not journal:
        dl = citing_doi.lower()
        if "journal.pone" in dl:
            journal = "PLOS ONE"
        elif "journal.pmed" in dl:
            journal = "PLOS Medicine"
        elif "s12936" in dl:
            journal = "Malaria Journal"
        elif "s41380" in dl:
            journal = "Molecular Psychiatry"
        elif "elife" in dl:
            journal = "eLife"
        elif "10.3389/" in dl:
            fm = re.search(r"Frontiers\s+in\s+[A-Za-z\s&]+", head)
            journal = fm.group(0).strip().splitlines()[0] if fm else "Frontiers"

    if not citing_year:
        ym = re.findall(r"\b(202[0-6]|201\d)\b", head)
        citing_year = max(ym) if ym else ""

    return citing_doi, citing_year, journal


def extract_retraction_date_from_finding_or_cr(
    evidence: str,
    retracted_doi: str,
    cr_cache: dict[str, dict[str, Any]],
) -> str:
    """Obtiene fecha exacta de retractación del evidence o de Crossref updated-by."""
    dm = re.search(r"retractado el (\d{4}-\d{2}-\d{2})", evidence)
    if dm:
        return dm.group(1)
    if retracted_doi:
        msg = fetch_crossref_meta(retracted_doi, cr_cache)
        for upd in msg.get("updated-by", []) or []:
            if not isinstance(upd, dict):
                continue
            utype = str(upd.get("type", "")).lower()
            ulabel = str(upd.get("label", "")).lower()
            if "retract" in utype or "retract" in ulabel:
                parts = (upd.get("updated") or {}).get("date-parts") or []
                if parts and parts[0]:
                    p = parts[0]
                    if len(p) >= 3:
                        return f"{p[0]:04d}-{p[1]:02d}-{p[2]:02d}"
                    if len(p) == 2:
                        return f"{p[0]:04d}-{p[1]:02d}"
                    return f"{p[0]:04d}"
    return "No disponible"


def extract_pdf_body_with_sections(pdf_path: Path) -> tuple[str, str, list[tuple[str, str]], dict[str, list[str]]]:
    """Extrae texto completo, sección References, lista de (sección, oración) del cuerpo y mapa de superíndices por línea."""
    doc = pymupdf.open(str(pdf_path))
    pages_text: list[str] = []
    superscript_lines: dict[str, list[str]] = {}

    for page in doc:
        pages_text.append(page.get_text("text"))
        # También detectar superíndices numéricos en cada línea (Nature/Springer/PLOS)
        pdict = page.get_text("dict")
        sizes = [
            sp.get("size", 10.0)
            for blk in pdict.get("blocks", [])
            if blk.get("type") == 0
            for ln in blk.get("lines", [])
            for sp in ln.get("spans", [])
            if str(sp.get("text", "")).strip()
        ]
        body_size = sorted(sizes)[len(sizes) // 2] if sizes else 10.0
        for blk in pdict.get("blocks", []):
            if blk.get("type") != 0:
                continue
            for ln in blk.get("lines", []):
                spans = ln.get("spans", [])
                line_plain = "".join(str(sp.get("text", "")) for sp in spans).strip()
                if not line_plain:
                    continue
                sups: list[str] = []
                for sp in spans:
                    stxt = str(sp.get("text", "")).strip()
                    ssize = float(sp.get("size", body_size))
                    sflags = int(sp.get("flags", 0))
                    is_sup = bool(sflags & 1) or (ssize < body_size * 0.80)
                    if is_sup and re.fullmatch(r"\d+(?:[,–\-]\d+)*", stxt):
                        sups.append(stxt)
                if sups:
                    key = re.sub(r"\s+", " ", line_plain)[:80]
                    superscript_lines[key] = sups
    doc.close()

    full_text = "\n".join(pages_text)
    sections_map = split_sections(full_text)
    refs_section = sections_map.get("references", "")

    # Cortar estrictamente el cuerpo ANTES del inicio de References
    if refs_section and len(refs_section) >= 50:
        anchor = refs_section[:120]
        cut_idx = full_text.rfind(anchor)
        body_text = full_text[:cut_idx] if cut_idx > 0 else full_text
    else:
        body_text = full_text

    # Construir párrafos etiquetados por sección canónica
    current_section = "Other"
    section_lines: list[tuple[str, list[str]]] = []
    buf: list[str] = []

    for raw_ln in body_text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            if buf:
                section_lines.append((current_section, buf))
                buf = []
            continue

        matched_sec: str | None = None
        if len(ln) <= 75 and not ln.endswith("."):
            for sec_name, pat in SECTION_PATTERNS:
                if sec_name == "Abstract" and current_section != "Other":
                    continue
                if pat.match(ln):
                    matched_sec = sec_name
                    break
            if matched_sec is None and current_section == "Abstract":
                if re.match(r"^(?:keywords?\s*:|competing\s+interests\s*:|author\s+summary\b|\d+\.?\s+[A-Z])", ln, re.I):
                    matched_sec = "Other"
        if matched_sec is not None:
            if buf:
                section_lines.append((current_section, buf))
                buf = []
            current_section = matched_sec
            continue

        # Ignorar pies/encabezados editoriales cortos (incluyendo headers con DOI propio de Frontiers)
        if re.match(
            r"^(?:PLOS\s+ONE|Frontiers\s+in\s+|frontiersin\.org|Page\s+\d+\s+of\s+\d+|\d+\s*/\s*\d+|"
            r"eLife\s+\d{4};|[A-Z][a-zA-Z'\-]+\s+et\s+al\.\s+10\.\d{4,9}/\S+|\d{1,3})$",
            ln,
            re.I,
        ) and len(ln) <= 110:
            continue
        buf.append(ln)
    if buf:
        section_lines.append((current_section, buf))

    # Segmentar en oraciones limpias conservando su sección
    sentences: list[tuple[str, str]] = []
    abbrev_protect = re.compile(r"\b(et\s+al|Fig|Figs|Table|Dr|Mr|Mrs|Prof|vs|i\.e|e\.g|Ref|Refs|No|Vol|approx)\.", re.IGNORECASE)

    for sec, lns in section_lines:
        para = " ".join(lns)
        # Reconstruir cortes de palabra por guion/soft-hyphen y eliminar caracteres de control ilegales en XML/XLSX
        para = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\u00ad\u200b\u200c\u200d\ufeff]", "", para)
        para = re.sub(r"([A-Za-z])-\s+([a-z])", r"\1\2", para)
        para = re.sub(r"\s+", " ", para).strip()
        if not para:
            continue
        protected = abbrev_protect.sub(lambda m: m.group(1) + "<DOT>", para)
        # Dividir en fin de oración (. ! ?) seguido de espacio y mayúscula/corchete/paréntesis
        parts = re.split(r"(?<=[.!?])\s+(?=[A-ZÁÉÍÓÚÑ0-9(\[\"“])", protected)
        for p in parts:
            s = p.replace("<DOT>", ".").strip()
            if len(s) >= 12:
                sentences.append((sec, s))

    return full_text, refs_section, sentences, superscript_lines


def _tokens_contain_index(num_expr: str, target_idx: int) -> bool:
    for part in num_expr.split(","):
        tok = part.strip()
        if not tok:
            continue
        m_rng = re.match(r"^(\d+)\s*[–—\-]\s*(\d+)$", tok)
        if m_rng:
            lo, hi = int(m_rng.group(1)), int(m_rng.group(2))
            if lo <= target_idx <= hi and (hi - lo) <= 50:
                return True
        elif tok.isdigit() and int(tok) == target_idx:
            return True
    return False


def find_citation_mentions(
    *,
    sentences: list[tuple[str, str]],
    ref_index: int | None,
    first_author: str,
    ref_year: int | None,
    uses_bracket_cites: bool,
    uses_paren_num_cites: bool,
    superscript_lines: dict[str, list[str]],
) -> list[tuple[int, str]]:
    """Localiza todas las menciones de la referencia retractada en `sentences`.

    Retorna lista ordenada de `(sent_idx, match_mode)`.
    """
    hits: list[tuple[int, str]] = []
    seen_idx: set[int] = set()

    author_clean = strip_diacritics(first_author).strip().lower()
    author_year_re = (
        re.compile(
            rf"\b{re.escape(author_clean)}\b[^.;\n]{{0,45}}\b{ref_year}[a-z]?\b",
            re.IGNORECASE,
        )
        if (len(author_clean) >= 2 and ref_year)
        else None
    )

    for s_idx, (_sec, sent) in enumerate(sentences):
        norm_sent = strip_diacritics(sent)
        matched_mode = ""

        # 1. Citas numéricas entre corchetes: [26], [24–27], [22, 26, 30]
        if ref_index is not None:
            for grp in re.findall(r"\[([0-9,\s–—\-]+)\]", sent):
                if _tokens_contain_index(grp, ref_index):
                    matched_mode = f"numérico [{ref_index}]"
                    break

        # 2. Citas autor-año: Lesné et al., 2006 / Gautret et al. (2020)
        if not matched_mode and author_year_re and author_year_re.search(norm_sent):
            matched_mode = f"autor-año ({first_author}, {ref_year})"

        # 3. Citas numéricas entre paréntesis (estilo Frontiers/Vancouver): (2), (26), (24–27), (2, 5)
        if not matched_mode and ref_index is not None and uses_paren_num_cites and not uses_bracket_cites:
            for m in re.finditer(r"(?<![A-Za-z0-9=<>±])\(([0-9,\s–—\-]+)\)", sent):
                grp = m.group(1).strip()
                # Evitar confusión con (1999) / (2020) o (0) o expresiones con "n = (26)"
                if re.fullmatch(r"(?:19|20)\d{2}", grp):
                    continue
                prefix = sent[max(0, m.start() - 18) : m.start()].lower()
                if re.search(r"\b(?:n\s*=|p\s*=|fig\.?|figure|table|group|stage|phase|step|eq\.?|equation)\s*$", prefix):
                    continue
                if _tokens_contain_index(grp, ref_index):
                    matched_mode = f"numérico ({ref_index})"
                    break

        # 4. Superíndices numéricos detectados en PyMuPDF (fallback para revistas con superíndices)
        if not matched_mode and ref_index is not None and not uses_bracket_cites:
            norm_s = re.sub(r"\s+", " ", sent)
            for lkey, sups in superscript_lines.items():
                if len(lkey) >= 20 and lkey in norm_s:
                    if any(_tokens_contain_index(sp, ref_index) for sp in sups):
                        matched_mode = f"superíndice ^{ref_index}"
                        break

        if matched_mode and s_idx not in seen_idx:
            seen_idx.add(s_idx)
            hits.append((s_idx, matched_mode))

    return hits


def classify_context(verbatim_context: str) -> tuple[str, list[str]]:
    """Clasifica determinísticamente el contexto de citación sin LLM."""
    ack_hits = sorted({m.group(0).lower() for m in RE_RETRACT_ACK.finditer(verbatim_context)})
    if ack_hits:
        return "RETRACTACION_RECONOCIDA", ack_hits
    crit_hits = sorted({m.group(0).lower() for m in RE_CRITIQUE_OR_ERROR.finditer(verbatim_context)})
    if crit_hits:
        return "CITA_CRITICA_O_ERROR", crit_hits
    return "USO_AFIRMATIVO_SIN_ADVERTENCIA", []


def compute_impact(context_class: str, section: str, mentions_in_body: int) -> str:
    """Calcula impacto potencial determinista."""
    if context_class in ("RETRACTACION_RECONOCIDA", "CITA_CRITICA_O_ERROR"):
        return "BAJO_CONTEXTUAL"
    if section in ("Methods", "Results") or mentions_in_body >= 3:
        return "ALTO"
    return "MEDIO"


def export_csv(rows: list[dict[str, Any]], out_csv: Path) -> None:
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in CSV_COLUMNS})


def _xlsx_safe(val: Any) -> Any:
    if isinstance(val, str):
        return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", val)
    return val


def export_xlsx(rows: list[dict[str, Any]], out_xlsx: Path) -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = "Citas_Retractadas"

    header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True, size=10)
    wrap_align = Alignment(vertical="top", wrap_text=True)
    top_align = Alignment(vertical="top", wrap_text=False)

    class_fills = {
        "USO_AFIRMATIVO_SIN_ADVERTENCIA": PatternFill(start_color="FCE4D6", end_color="FCE4D6", fill_type="solid"),
        "CITA_CRITICA_O_ERROR": PatternFill(start_color="FFF2CC", end_color="FFF2CC", fill_type="solid"),
        "RETRACTACION_RECONOCIDA": PatternFill(start_color="E2EFDA", end_color="E2EFDA", fill_type="solid"),
    }
    impact_fills = {
        "ALTO": PatternFill(start_color="F8CBAD", end_color="F8CBAD", fill_type="solid"),
        "MEDIO": PatternFill(start_color="FFE699", end_color="FFE699", fill_type="solid"),
        "BAJO_CONTEXTUAL": PatternFill(start_color="C6E0B4", end_color="C6E0B4", fill_type="solid"),
    }

    # Encabezados
    ws.append(CSV_COLUMNS)
    for col_idx in range(1, len(CSV_COLUMNS) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    ws.row_dimensions[1].height = 26

    # Filas de datos
    for r_idx, row in enumerate(rows, start=2):
        ws.append([_xlsx_safe(row.get(k, "")) for k in CSV_COLUMNS])
        for c_idx, col_name in enumerate(CSV_COLUMNS, start=1):
            cell = ws.cell(row=r_idx, column=c_idx)
            if col_name in ("verbatim_context", "observacion_automatica", "revision_humana"):
                cell.alignment = wrap_align
            else:
                cell.alignment = top_align
            if col_name == "context_class" and row.get(col_name) in class_fills:
                cell.fill = class_fills[row[col_name]]
                cell.font = Font(bold=True, size=10)
            if col_name == "impacto_potencial" and row.get(col_name) in impact_fills:
                cell.fill = impact_fills[row[col_name]]
                cell.font = Font(bold=True, size=10)
        # Altura estimada según longitud del contexto literal
        ctx_len = len(str(row.get("verbatim_context", "")))
        ws.row_dimensions[r_idx].height = max(24, min(140, 16 * (ctx_len // 85 + 2)))

    # Encabezado fijo + autofiltro
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(CSV_COLUMNS))}{max(1, len(rows) + 1)}"

    # Anchos de columna calibrados
    col_widths = {
        "pdf_file": 28,
        "citing_doi": 30,
        "citing_year": 11,
        "journal": 26,
        "retracted_ref_index": 14,
        "retracted_doi": 32,
        "retraction_date": 15,
        "section": 15,
        "mentions_in_body": 14,
        "context_class": 30,
        "impacto_potencial": 18,
        "verbatim_context": 80,
        "observacion_automatica": 42,
        "revision_humana": 26,
    }
    for idx, col_name in enumerate(CSV_COLUMNS, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = col_widths.get(col_name, 18)

    # --- Segunda hoja: Resumen ---
    ws_sum = wb.create_sheet(title="Resumen")
    ws_sum["A1"] = "Resumen de Auditoría de Contexto Post-Retractación (Determinista, v1.0.0)"
    ws_sum["A1"].font = Font(bold=True, size=13, color="1F4E78")

    unique_pdfs = len({r["pdf_file"] for r in rows})
    unique_pairs = len({(r["pdf_file"], r["retracted_doi"]) for r in rows})
    total_mentions = len(rows)

    ws_sum["A3"] = "Indicador global"
    ws_sum["B3"] = "Valor"
    for c in ("A3", "B3"):
        ws_sum[c].fill = header_fill
        ws_sum[c].font = header_font
    ws_sum.append(["Artículos citantes analizados (PDFs únicos)", unique_pdfs])
    ws_sum.append(["Pares únicos (artículo citante × referencia retractada)", unique_pairs])
    ws_sum.append(["Total de menciones/filas en contexto extraídas", total_mentions])

    # Tabla 1: Conteos por context_class
    row_cursor = 8
    ws_sum.cell(row=row_cursor, column=1, value="Conteo por context_class").font = Font(bold=True, size=11)
    row_cursor += 1
    for ci, lbl in enumerate(["context_class", "Menciones (filas)", "% Menciones", "Pares únicos (artículo×ref)"], start=1):
        cell = ws_sum.cell(row=row_cursor, column=ci, value=lbl)
        cell.fill = header_fill
        cell.font = header_font
    row_cursor += 1
    class_counts = Counter(r["context_class"] for r in rows)
    # Clasificación a nivel de par único (prioridad: si alguna mención reconoce retractación -> RETRACTACION_RECONOCIDA; luego CRITICA; si no AFIRMATIVO)
    pair_best_class: dict[tuple[str, str], str] = {}
    prio = {"RETRACTACION_RECONOCIDA": 3, "CITA_CRITICA_O_ERROR": 2, "USO_AFIRMATIVO_SIN_ADVERTENCIA": 1}
    for r in rows:
        pk = (r["pdf_file"], r["retracted_doi"])
        cur = pair_best_class.get(pk)
        if cur is None or prio[r["context_class"]] > prio[cur]:
            pair_best_class[pk] = r["context_class"]
    pair_class_counts = Counter(pair_best_class.values())

    for cls in ("USO_AFIRMATIVO_SIN_ADVERTENCIA", "CITA_CRITICA_O_ERROR", "RETRACTACION_RECONOCIDA"):
        cnt = class_counts.get(cls, 0)
        pct = f"{(cnt / total_mentions * 100):.1f}%" if total_mentions else "0.0%"
        ws_sum.cell(row=row_cursor, column=1, value=cls)
        ws_sum.cell(row=row_cursor, column=2, value=cnt)
        ws_sum.cell(row=row_cursor, column=3, value=pct)
        ws_sum.cell(row=row_cursor, column=4, value=pair_class_counts.get(cls, 0))
        row_cursor += 1

    # Tabla 2: Conteos por section
    row_cursor += 1
    ws_sum.cell(row=row_cursor, column=1, value="Conteo por sección (section)").font = Font(bold=True, size=11)
    row_cursor += 1
    for ci, lbl in enumerate(["section", "Menciones (filas)", "% Menciones", "Uso afirmativo", "Crítica / error", "Retractación reconocida"], start=1):
        cell = ws_sum.cell(row=row_cursor, column=ci, value=lbl)
        cell.fill = header_fill
        cell.font = header_font
    row_cursor += 1
    sec_order = ["Abstract", "Introduction", "Methods", "Results", "Discussion", "Other", "References_only"]
    for sec in sec_order:
        sec_rows = [r for r in rows if r["section"] == sec]
        if not sec_rows:
            continue
        cnt = len(sec_rows)
        pct = f"{(cnt / total_mentions * 100):.1f}%" if total_mentions else "0.0%"
        ws_sum.cell(row=row_cursor, column=1, value=sec)
        ws_sum.cell(row=row_cursor, column=2, value=cnt)
        ws_sum.cell(row=row_cursor, column=3, value=pct)
        ws_sum.cell(row=row_cursor, column=4, value=sum(1 for r in sec_rows if r["context_class"] == "USO_AFIRMATIVO_SIN_ADVERTENCIA"))
        ws_sum.cell(row=row_cursor, column=5, value=sum(1 for r in sec_rows if r["context_class"] == "CITA_CRITICA_O_ERROR"))
        ws_sum.cell(row=row_cursor, column=6, value=sum(1 for r in sec_rows if r["context_class"] == "RETRACTACION_RECONOCIDA"))
        row_cursor += 1

    # Tabla 3: Conteos por impacto_potencial
    row_cursor += 1
    ws_sum.cell(row=row_cursor, column=1, value="Conteo por impacto_potencial").font = Font(bold=True, size=11)
    row_cursor += 1
    for ci, lbl in enumerate(["impacto_potencial", "Menciones (filas)", "% Menciones"], start=1):
        cell = ws_sum.cell(row=row_cursor, column=ci, value=lbl)
        cell.fill = header_fill
        cell.font = header_font
    row_cursor += 1
    imp_counts = Counter(r["impacto_potencial"] for r in rows)
    for imp in ("ALTO", "MEDIO", "BAJO_CONTEXTUAL"):
        cnt = imp_counts.get(imp, 0)
        pct = f"{(cnt / total_mentions * 100):.1f}%" if total_mentions else "0.0%"
        ws_sum.cell(row=row_cursor, column=1, value=imp)
        ws_sum.cell(row=row_cursor, column=2, value=cnt)
        ws_sum.cell(row=row_cursor, column=3, value=pct)
        row_cursor += 1

    ws_sum.freeze_panes = "A4"
    for col_i, w in enumerate([36, 18, 16, 26, 16, 24], start=1):
        ws_sum.column_dimensions[get_column_letter(col_i)].width = w

    out_xlsx.parent.mkdir(parents=True, exist_ok=True)
    wb.save(str(out_xlsx))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Exportador determinista de contexto de citación post-retractación (CSV + XLSX)."
    )
    parser.add_argument(
        "--manifests-dir",
        default="audit_output",
        help="Directorio raíz donde buscar audit_manifest.json recursivamente (usado junto con --pdf-dir).",
    )
    parser.add_argument(
        "--pdf-dir",
        default=".",
        help="Directorio donde residen los PDFs auditados correspondientes a --manifests-dir.",
    )
    parser.add_argument(
        "--source",
        action="append",
        default=[],
        metavar="MANIFEST_GLOB::PDF_DIR",
        help="Par repetible 'glob_de_manifests::carpeta_pdfs' para combinar múltiples lotes de auditoría.",
    )
    parser.add_argument(
        "--out-dir",
        default="zombie_context_out",
        help="Directorio de salida para zombie_citations_context.csv y .xlsx (por defecto: ./zombie_context_out).",
    )
    args = parser.parse_args()

    search_specs: list[tuple[str, Path, str]] = []
    for idx, spec in enumerate(args.source, start=1):
        if "::" not in spec:
            parser.error(f"Formato inválido en --source '{spec}'; use 'MANIFEST_GLOB::PDF_DIR'.")
        m_glob, p_dir = spec.split("::", 1)
        search_specs.append((m_glob.strip(), Path(p_dir.strip()), f"batch_{idx}"))
    if not search_specs:
        m_root = Path(args.manifests_dir)
        search_specs.append((str(m_root / "**" / "audit_manifest.json"), Path(args.pdf_dir), "default"))

    out_dir = Path(args.out_dir)
    corpus = discover_corpus(search_specs)
    cr_cache: dict[str, dict[str, Any]] = {}
    rows: list[dict[str, Any]] = []

    print(f"Descubiertos {len(corpus)} artículos con citas a artículos retractados (REF-02a/b).")

    for item in corpus:
        manifest = json.loads(item.manifest_path.read_text(encoding="utf-8"))
        full_text, refs_section, sentences, superscript_lines = extract_pdf_body_with_sections(item.pdf_path)
        citing_doi, citing_year, journal = extract_citing_metadata(item.pdf_path, full_text, cr_cache)
        parsed_refs = parse_references(refs_section, self_dois=[citing_doi] if citing_doi else [])
        refs_by_doi = {r.doi.lower(): r for r in parsed_refs if r.doi}
        refs_by_idx = {r.index: r for r in parsed_refs}

        body_concat = " ".join(s for _, s in sentences)
        bracket_cites_cnt = len(re.findall(r"\[\d+(?:[,\s–—\-]+\d+)*\]", body_concat))
        paren_cites_cnt = len(re.findall(r"(?<![A-Za-z0-9=<>±])\(\d{1,3}(?:[,\s–—\-]+\d{1,3})*\)", body_concat))
        uses_bracket = bracket_cites_cnt >= 5 and bracket_cites_cnt >= paren_cites_cnt
        uses_paren_num = (not uses_bracket) and (paren_cites_cnt >= 5)

        seen_ret_dois: set[str] = set()
        for finding in manifest.get("findings", []):
            if finding.get("rule_id") not in ("REF-02a", "REF-02b"):
                continue
            loc = str(finding.get("location", ""))
            if "(DOI propio:" in loc:
                continue

            m_idx = re.search(r"Referencia\s+#(\d+)", loc)
            ref_idx = int(m_idx.group(1)) if m_idx else None
            m_doi = re.search(r"DOI:\s*(\S+?)\)\s*$", loc) or re.search(r"DOI:\s*(\S+)", loc)
            ret_doi = m_doi.group(1).strip().rstrip(".,;:") if m_doi else ""
            if not ret_doi or ret_doi.lower() in seen_ret_dois:
                continue
            seen_ret_dois.add(ret_doi.lower())

            evidence = str(finding.get("evidence", ""))
            ret_date = extract_retraction_date_from_finding_or_cr(evidence, ret_doi, cr_cache)

            # Obtener autor/año de la referencia retractada desde parse_references o Crossref
            pref = refs_by_doi.get(ret_doi.lower()) or (refs_by_idx.get(ref_idx) if ref_idx is not None else None)
            first_author = pref.first_author_surname if pref else ""
            ref_year = pref.year if pref else None
            if (not first_author or not ref_year) and ret_doi:
                rmeta = fetch_crossref_meta(ret_doi, cr_cache)
                if not first_author:
                    auths = rmeta.get("author") or []
                    if auths and isinstance(auths[0], dict):
                        first_author = str(auths[0].get("family", "")).strip()
                if not ref_year:
                    for k in ("published-print", "published-online", "issued"):
                        parts = (rmeta.get(k) or {}).get("date-parts") or []
                        if parts and parts[0]:
                            try:
                                ref_year = int(parts[0][0])
                                break
                            except (TypeError, ValueError):
                                pass

            mentions = find_citation_mentions(
                sentences=sentences,
                ref_index=ref_idx,
                first_author=first_author,
                ref_year=ref_year,
                uses_bracket_cites=uses_bracket,
                uses_paren_num_cites=uses_paren_num,
                superscript_lines=superscript_lines,
            )

            total_m = len(mentions)
            post_ret_note = ""
            if citing_year.isdigit() and len(ret_date) >= 4 and ret_date[:4].isdigit():
                cy, ry = int(citing_year), int(ret_date[:4])
                if cy > ry:
                    post_ret_note = f"Citado {cy - ry} año(s) DESPUÉS de la retractación ({ret_date})."
                elif cy == ry:
                    post_ret_note = f"Citado el mismo año de la retractación ({ret_date})."
                else:
                    post_ret_note = f"Citado antes de la fecha formal de retractación ({ret_date})."

            if not mentions:
                # Referencia presente en bibliografía sin mención localizable en cuerpo
                raw_bib = pref.raw[:350] if pref else evidence[:350]
                rows.append(
                    {
                        "pdf_file": item.pdf_path.name,
                        "citing_doi": citing_doi,
                        "citing_year": citing_year,
                        "journal": journal,
                        "retracted_ref_index": ref_idx if ref_idx is not None else "",
                        "retracted_doi": ret_doi,
                        "retraction_date": ret_date,
                        "section": "References_only",
                        "mentions_in_body": 0,
                        "context_class": "USO_AFIRMATIVO_SIN_ADVERTENCIA",
                        "impacto_potencial": "MEDIO",
                        "verbatim_context": f"[Solo localizado en Bibliografía] {raw_bib}",
                        "observacion_automatica": f"Sin mención localizada en cuerpo (posible tabla/superíndice no estándar). {post_ret_note}".strip(),
                        "revision_humana": "",
                    }
                )
            else:
                for sent_i, match_mode in mentions:
                    sec = sentences[sent_i][0]
                    lo = max(0, sent_i - 1)
                    hi = min(len(sentences), sent_i + 2)
                    verbatim = " ".join(sentences[j][1] for j in range(lo, hi))
                    ctx_class, kw_hits = classify_context(verbatim)
                    impact = compute_impact(ctx_class, sec, total_m)
                    if ctx_class == "RETRACTACION_RECONOCIDA":
                        obs = f"Patrón {match_mode}; reconoce retractación (términos: {', '.join(kw_hits)}). {post_ret_note}".strip()
                    elif ctx_class == "CITA_CRITICA_O_ERROR":
                        obs = f"Patrón {match_mode}; cita crítica/error (términos: {', '.join(kw_hits)}). {post_ret_note}".strip()
                    else:
                        obs = f"Patrón {match_mode}; uso afirmativo sin advertencia en {sec} ({total_m} mención/es). {post_ret_note}".strip()
                    rows.append(
                        {
                            "pdf_file": item.pdf_path.name,
                            "citing_doi": citing_doi,
                            "citing_year": citing_year,
                            "journal": journal,
                            "retracted_ref_index": ref_idx if ref_idx is not None else "",
                            "retracted_doi": ret_doi,
                            "retraction_date": ret_date,
                            "section": sec,
                            "mentions_in_body": total_m,
                            "context_class": ctx_class,
                            "impacto_potencial": impact,
                            "verbatim_context": verbatim,
                            "observacion_automatica": obs,
                            "revision_humana": "",
                        }
                    )

    out_csv = out_dir / "zombie_citations_context.csv"
    out_xlsx = out_dir / "zombie_citations_context.xlsx"
    export_csv(rows, out_csv)
    export_xlsx(rows, out_xlsx)
    print(f"Exportadas {len(rows)} filas de {len({r['pdf_file'] for r in rows})} artículos ->")
    print(f"  CSV : {out_csv}")
    print(f"  XLSX: {out_xlsx}")

    # Resumen por stdout
    print("\n--- RESUMEN POR context_class (menciones) ---")
    for k, v in Counter(r["context_class"] for r in rows).most_common():
        print(f"  {k}: {v}")
    print("\n--- RESUMEN POR impacto_potencial (menciones) ---")
    for k, v in Counter(r["impacto_potencial"] for r in rows).most_common():
        print(f"  {k}: {v}")
    print("\n--- RESUMEN POR section (menciones) ---")
    for k, v in Counter(r["section"] for r in rows).most_common():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
