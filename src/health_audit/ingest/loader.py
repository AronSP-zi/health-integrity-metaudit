"""Ingesta endurecida de manuscritos (PDF/DOCX/TXT/MD), tablas (CSV/TSV) y scripts (SEC-01/04)."""

from __future__ import annotations

import csv
import io
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from health_audit.ingest.security import (
    SecurityError,
    inspect_pdf_active_content,
    inspect_pypdf_pages_and_annots,
    is_csv_formula_injection,
    parse_xml_safe,
    sanitize_csv_cell,
    validate_safe_path,
    validate_zip_safety,
)

SUPPORTED_MANUSCRIPT_EXTS = {".pdf", ".docx", ".txt", ".md"}
SUPPORTED_TABULAR_EXTS = {".csv", ".tsv"}
SUPPORTED_SCRIPT_EXTS = {".py", ".r"}


@dataclass
class PageText:
    page_number: int
    text: str


@dataclass
class TabularDataset:
    name: str
    path: Path
    columns: list[str]
    raw_rows: list[list[str]]
    sanitized_rows: list[list[str]]
    formula_injection_cells: list[tuple[int, str, str]] = field(default_factory=list)


@dataclass
class ScriptFile:
    name: str
    path: Path
    language: str
    content: str


@dataclass
class ManuscriptTable:
    caption: str
    headers: list[str]
    rows: list[list[str]]
    page: int | None = None


@dataclass
class LoadedPackage:
    input_root: Path
    manuscript_path: Path
    manuscript_name: str
    file_format: str
    pdf_backend: str | None
    pages: list[PageText]
    full_text: str
    language: str
    is_scanned_pdf: bool
    avg_chars_per_page: float
    sections: dict[str, str]
    manuscript_tables: list[ManuscriptTable]
    tabular_datasets: list[TabularDataset]
    scripts: list[ScriptFile]
    supplementary_files: list[str]
    all_input_files: list[Path]
    hidden_text_spans: list[dict[str, Any]] = field(default_factory=list)
    pdf_active_tokens: list[str] = field(default_factory=list)
    vba_macros: list[str] = field(default_factory=list)
    file_metadata: dict[str, Any] = field(default_factory=dict)
    self_dois: list[str] = field(default_factory=list)


def normalize_number_str(raw: str, lang: str = "auto") -> float | None:
    """Normaliza separadores decimales (',' vs '.') y de miles según idioma."""
    s = raw.strip().replace("\u00a0", "").replace(" ", "")
    if not s:
        return None
    # Quita signo de porcentaje si viniera pegado
    if s.endswith("%"):
        s = s[:-1]
    if not re.match(r"^[+-]?\d[\d.,]*$", s):
        return None

    has_comma = "," in s
    has_dot = "." in s

    if has_comma and has_dot:
        # El último separador es el decimal
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif has_comma:
        parts = s.split(",")
        if len(parts) == 2:
            right = parts[1]
            if len(right) == 3 and lang == "en":
                s = s.replace(",", "")
            elif len(right) == 3 and len(parts[0].lstrip("+-")) >= 1 and lang != "es":
                # En inglés 1,250 es mil doscientos cincuenta; si hay ambigüedad y lang == auto,
                # si el prefijo es 0 (0,250) es claramente decimal.
                if parts[0].lstrip("+-") == "0":
                    s = s.replace(",", ".")
                else:
                    s = s.replace(",", "")
            else:
                s = s.replace(",", ".")
        else:
            # Múltiples comas => separador de miles
            s = s.replace(",", "")
    elif has_dot:
        parts = s.split(".")
        if len(parts) > 2:
            s = s.replace(".", "")
        elif len(parts) == 2 and len(parts[1]) == 3 and lang == "es" and parts[0].lstrip("+-") != "0":
            # En español 1.250 suele ser separador de miles cuando no empieza en 0
            # Solo convertir si el número entero resultante es >= 1000 y no parece p-valor
            s = s.replace(".", "")

    try:
        return float(s)
    except ValueError:
        return None


_ES_MARKERS = {
    "resumen", "métodos", "metodos", "resultados", "discusión", "discusion",
    "conclusiones", "referencias", "bibliografía", "bibliografia", "pacientes",
    "estudio", "mediante", "entre", "para", "como", "según", "segun", "ética",
    "etica", "aleatorizado", "muestra", "análisis", "analisis",
}
_EN_MARKERS = {
    "abstract", "methods", "results", "discussion", "conclusions", "references",
    "patients", "study", "between", "with", "from", "using", "ethics",
    "randomized", "randomised", "sample", "analysis", "trial", "cohort",
}


def detect_language(text: str, forced_lang: str = "auto") -> str:
    """Detecta idioma predominante ('es' o 'en') de forma determinística."""
    if forced_lang in ("es", "en"):
        return forced_lang
    tokens = re.findall(r"[a-záéíóúñü]+", text.lower())
    es_hits = sum(1 for t in tokens if t in _ES_MARKERS)
    en_hits = sum(1 for t in tokens if t in _EN_MARKERS)
    return "es" if es_hits >= en_hits else "en"


_SECTION_HEADERS: list[tuple[str, re.Pattern[str]]] = [
    ("abstract", re.compile(r"^\s*(?:#+\s*)?(?:abstract|resumen)\b", re.IGNORECASE)),
    ("introduction", re.compile(r"^\s*(?:#+\s*)?(?:introduction|introducción|introduccion|background|antecedentes)\b", re.IGNORECASE)),
    ("methods", re.compile(r"^\s*(?:#+\s*)?(?:methods|materials\s+and\s+methods|methodology|métodos|metodos|materiales\s+y\s+métodos|metodología|metodologia|pacientes\s+y\s+métodos)\b", re.IGNORECASE)),
    ("results", re.compile(r"^\s*(?:#+\s*)?(?:results|resultados|case\s+presentation|presentación\s+del\s+caso|presentacion\s+del\s+caso)\b", re.IGNORECASE)),
    ("discussion", re.compile(r"^\s*(?:#+\s*)?(?:discussion|discusión|discusion)\b", re.IGNORECASE)),
    ("conclusions", re.compile(r"^\s*(?:#+\s*)?(?:conclusions?|conclusiones?)\b", re.IGNORECASE)),
    ("declarations", re.compile(r"^\s*(?:#+\s*)?(?:declarations|declaraciones|ethics|ética|funding|financiamiento|conflict|acknowledg|data\s+availability|disponibilidad\s+de\s+datos)\b", re.IGNORECASE)),
    ("references", re.compile(r"^\s*(?:#+\s*)?(?:references|referencias|bibliografía|bibliografia)\b", re.IGNORECASE)),
]


_STANDALONE_REFS_HEADER_RE = re.compile(
    r"^\s*(?:#+\s*)?(?:references|referencias|bibliograf[ií]a)\s*:?\s*$",
    re.IGNORECASE,
)


def split_sections(full_text: str) -> dict[str, str]:
    """Divide el manuscrito en secciones canónicas de forma determinística.

    Evita que encabezados de columna de tabla titulados 'References' en páginas intermedias
    secuestren la sección bibliográfica real ubicada al final del manuscrito.
    """
    lines = full_text.splitlines()
    n_lines = len(lines)

    # Localizar el encabezado real de referencias: preferir la última aparición independiente
    ref_candidates: list[int] = []
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if len(stripped) <= 90 and _STANDALONE_REFS_HEADER_RE.match(stripped):
            ref_candidates.append(idx)
    if not ref_candidates:
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if len(stripped) <= 90 and _SECTION_HEADERS[-1][1].match(stripped):
                ref_candidates.append(idx)

    # Si hay múltiples candidatos 'References' (p. ej. columna de tabla en pág. 5 y bibliografía en pág. 12),
    # descartar encabezados de columna de tabla sin contenido bibliográfico y tomar el último candidato válido.
    def _looks_like_bib_start(cand_idx: int) -> bool:
        window = "\n".join(lines[cand_idx + 1 : cand_idx + 20])
        if not window.strip():
            return False
        has_bib_cue = bool(
            re.search(r"10\.\d{4,9}/|doi\s*:|pmid\s*:|\b(?:19|20)\d{2}\b", window, re.IGNORECASE)
        )
        # En una columna de tabla como "References\nPolymer NPs\nPLGA\nAβ", muchas líneas son muy cortas (<18 chars)
        non_empty = [ln.strip() for ln in lines[cand_idx + 1 : cand_idx + 15] if ln.strip()]
        if not non_empty:
            return False
        avg_len = sum(len(x) for x in non_empty) / len(non_empty)
        return has_bib_cue and avg_len >= 18.0

    true_refs_line_idx: int | None = None
    if ref_candidates:
        bib_candidates = [i for i in ref_candidates if _looks_like_bib_start(i)]
        pool = bib_candidates if bib_candidates else ref_candidates
        late_candidates = [i for i in pool if i >= n_lines * 0.45]
        true_refs_line_idx = late_candidates[-1] if late_candidates else pool[-1]

    buckets: dict[str, list[str]] = {"header": []}
    current = "header"
    for idx, line in enumerate(lines):
        matched_section: str | None = None
        stripped = line.strip()
        if true_refs_line_idx is not None and idx == true_refs_line_idx:
            matched_section = "references"
        elif current != "references" and len(stripped) <= 90:
            for sec_name, pattern in _SECTION_HEADERS:
                if sec_name == "references":
                    continue
                if pattern.match(stripped):
                    matched_section = sec_name
                    break
        if matched_section is not None:
            current = matched_section
            buckets.setdefault(current, [])
        buckets.setdefault(current, []).append(line)
    return {k: "\n".join(v).strip() for k, v in buckets.items()}


def _extract_markdown_tables(text: str) -> list[ManuscriptTable]:
    """Extrae tablas en formato Markdown o separadas por '|' dentro del manuscrito."""
    tables: list[ManuscriptTable] = []
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx].strip()
        if line.startswith("|") and line.endswith("|") and idx + 1 < len(lines):
            sep_line = lines[idx + 1].strip()
            if re.match(r"^\|[\s:\-|]+\|$", sep_line):
                caption = lines[idx - 1].strip() if idx > 0 else f"Table {len(tables) + 1}"
                headers = [c.strip() for c in line.strip("|").split("|")]
                rows: list[list[str]] = []
                idx += 2
                while idx < len(lines):
                    row_line = lines[idx].strip()
                    if not (row_line.startswith("|") and row_line.endswith("|")):
                        break
                    rows.append([c.strip() for c in row_line.strip("|").split("|")])
                    idx += 1
                tables.append(ManuscriptTable(caption=caption, headers=headers, rows=rows, page=1))
                continue
        idx += 1
    return tables


_XREF_REF_RE = re.compile(r"\b(\d+)\s+0\s+R\b")
_PDF_TOKEN_RE = re.compile(r"/(JavaScript|JS|Launch|SubmitForm|ImportData|URI)(?=[\s<>\[\]()/%/]|$)")


def _inspect_pymupdf_pages_and_annots(doc: Any) -> set[str]:
    """Inspecciona diccionarios de páginas y `/Annots` vía PyMuPDF buscando `/AA`, `/JavaScript`, `/JS` y `/Launch`."""
    found: set[str] = set()

    def _collect_text_with_refs(raw_val: str, depth: int = 0, visited: set[int] | None = None) -> str:
        if visited is None:
            visited = set()
        parts = [raw_val]
        if depth >= 3:
            return raw_val
        for m in _XREF_REF_RE.finditer(raw_val):
            xref = int(m.group(1))
            if xref in visited or xref <= 0:
                continue
            visited.add(xref)
            try:
                sub = str(doc.xref_object(xref, compressed=False))
                parts.append(_collect_text_with_refs(sub, depth + 1, visited))
            except Exception:
                continue
        return "\n".join(parts)

    def _scan_blob(blob: str, *, allow_uri: bool, mark_aa: bool) -> None:
        dangerous = {"JavaScript", "JS", "Launch", "SubmitForm", "ImportData"}
        if not allow_uri:
            dangerous.add("URI")
        hits = {m.group(1) for m in _PDF_TOKEN_RE.finditer(blob)}
        if hits & dangerous:
            if mark_aa:
                found.add("/AA")
            for tok in ("JavaScript", "JS", "Launch"):
                if tok in hits:
                    found.add(f"/{tok}")

    for page_idx in range(len(doc)):
        try:
            page_xref = int(doc[page_idx].xref)
        except Exception:
            continue
        if page_xref <= 0:
            continue

        # 1. Revisar /AA, /JavaScript, /JS, /Launch en el diccionario de página
        for key in ("JavaScript", "JS", "Launch"):
            try:
                ktype, kval = doc.xref_get_key(page_xref, key)
                if ktype != "null" and kval and kval != "null":
                    found.add(f"/{key}")
            except Exception:
                pass
        try:
            aa_type, aa_val = doc.xref_get_key(page_xref, "AA")
            if aa_type != "null" and aa_val and aa_val != "null":
                blob = _collect_text_with_refs(str(aa_val))
                _scan_blob(blob, allow_uri=False, mark_aa=True)
        except Exception:
            pass

        # 2. Revisar cada anotación en /Annots de la página
        try:
            ann_type, ann_val = doc.xref_get_key(page_xref, "Annots")
            if ann_type == "null" or not ann_val or ann_val == "null":
                continue
            ann_blob = str(ann_val)
            if ann_type == "xref":
                m_arr = _XREF_REF_RE.search(ann_blob)
                if m_arr:
                    ann_blob = str(doc.xref_object(int(m_arr.group(1)), compressed=False))
            for m_ref in _XREF_REF_RE.finditer(ann_blob):
                annot_xref = int(m_ref.group(1))
                if annot_xref <= 0:
                    continue
                for key in ("JavaScript", "JS", "Launch"):
                    try:
                        ktype, kval = doc.xref_get_key(annot_xref, key)
                        if ktype != "null" and kval and kval != "null":
                            found.add(f"/{key}")
                    except Exception:
                        pass
                try:
                    aa_t, aa_v = doc.xref_get_key(annot_xref, "AA")
                    if aa_t != "null" and aa_v and aa_v != "null":
                        _scan_blob(_collect_text_with_refs(str(aa_v)), allow_uri=False, mark_aa=True)
                except Exception:
                    pass
                try:
                    a_t, a_v = doc.xref_get_key(annot_xref, "A")
                    if a_t != "null" and a_v and a_v != "null":
                        # Permitir /URI y /GoTo en enlaces normales (/A), pero bloquear /JavaScript, /JS, /Launch
                        _scan_blob(_collect_text_with_refs(str(a_v)), allow_uri=True, mark_aa=False)
                except Exception:
                    pass
        except Exception:
            pass

    return found


def _load_pdf(
    path: Path,
    min_chars_per_page: int,
    prefer_pypdf: bool = False,
) -> tuple[list[PageText], list[dict[str, Any]], list[str], dict[str, Any], str]:
    """Adaptador PDF: PyMuPDF en Desktop-Full, fallback puro Python pypdf en PWA-Core."""
    raw_bytes = path.read_bytes()
    active_tokens_set: set[str] = set(inspect_pdf_active_content(raw_bytes))
    hidden_spans: list[dict[str, Any]] = []
    pages: list[PageText] = []
    metadata: dict[str, Any] = {}

    fitz_module: Any = None
    if not prefer_pypdf:
        try:
            import pymupdf as fitz_module  # type: ignore[import-not-found]
        except ImportError:
            fitz_module = None

    if fitz_module is not None:
        backend = "pymupdf"
        doc = fitz_module.open(stream=raw_bytes, filetype="pdf")
        try:
            metadata = {k: str(v) for k, v in (doc.metadata or {}).items() if v}
            # Inspección estructural SEC-04 en páginas y /Annots vía PyMuPDF
            active_tokens_set.update(_inspect_pymupdf_pages_and_annots(doc))
            # Verificar capas OCG ocultas
            try:
                ocgs = doc.get_ocgs()
                if isinstance(ocgs, dict):
                    for xref_key in sorted(ocgs.keys()):
                        info = ocgs[xref_key]
                        if isinstance(info, dict) and info.get("on") is False:
                            hidden_spans.append(
                                {
                                    "page": 1,
                                    "reason": "capa_ocg_oculta",
                                    "text": f"OCG oculta: {info.get('name', xref_key)}",
                                }
                            )
            except Exception:
                pass

            for page_idx in range(len(doc)):
                page = doc[page_idx]
                page_num = page_idx + 1
                page_text = page.get_text("text") or ""
                pages.append(PageText(page_number=page_num, text=page_text))

                # Recopilar rectángulos con relleno no blanco e imágenes (banners, encabezados de tabla)
                # para NO marcar texto blanco legible sobre cajas oscuras/coloreadas como evasión SEC-01.
                dark_bg_rects: list[Any] = []
                try:
                    for drawing in page.get_drawings():
                        fill = drawing.get("fill")
                        rect = drawing.get("rect")
                        if fill is not None and rect is not None:
                            if isinstance(fill, (tuple, list)) and fill and min(float(v) for v in fill) < 0.90:
                                dark_bg_rects.append(rect)
                            elif isinstance(fill, (int, float)) and float(fill) < 0.90:
                                dark_bg_rects.append(rect)
                except Exception:
                    pass
                try:
                    for img_info in page.get_image_info():
                        bbox = img_info.get("bbox")
                        if bbox:
                            dark_bg_rects.append(fitz_module.Rect(bbox))
                except Exception:
                    pass

                # Inspección SEC-01 de texto blanco sobre fondo blanco o micro-fuente (< 2 pt)
                text_dict = page.get_text("dict")
                white_line_texts: list[str] = []
                for block in text_dict.get("blocks", []):
                    for line in block.get("lines", []):
                        line_white_parts: list[str] = []
                        for span in line.get("spans", []):
                            span_text = str(span.get("text", "")).strip()
                            if not span_text:
                                continue
                            color_int = int(span.get("color", 0))
                            r = (color_int >> 16) & 0xFF
                            g = (color_int >> 8) & 0xFF
                            b = color_int & 0xFF
                            size = float(span.get("size", 10.0))
                            bbox = span.get("bbox")
                            if r >= 250 and g >= 250 and b >= 250:
                                on_colored_bg = False
                                if bbox and dark_bg_rects:
                                    sp_rect = fitz_module.Rect(bbox)
                                    on_colored_bg = any(dr.intersects(sp_rect) for dr in dark_bg_rects)
                                if not on_colored_bg:
                                    line_white_parts.append(span_text)
                            elif size < 2.0 and len(span_text) >= 4:
                                hidden_spans.append(
                                    {
                                        "page": page_num,
                                        "reason": f"micro_fuente_{size:.2f}pt",
                                        "text": span_text,
                                    }
                                )
                        if line_white_parts:
                            joined = " ".join(line_white_parts).strip()
                            if len(joined) >= 6:
                                white_line_texts.append(joined)
                for wt in white_line_texts:
                    hidden_spans.append(
                        {
                            "page": page_num,
                            "reason": "texto_blanco_invisible",
                            "text": wt,
                        }
                    )
        finally:
            doc.close()
    else:
        backend = "pypdf"
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(raw_bytes))
        if reader.metadata:
            metadata = {str(k).lstrip("/"): str(v) for k, v in reader.metadata.items() if v}
        try:
            active_tokens_set.update(inspect_pypdf_pages_and_annots(reader))
        except Exception:
            pass
        for page_idx, page in enumerate(reader.pages):
            text = page.extract_text() or ""
            pages.append(PageText(page_number=page_idx + 1, text=text))

    # También inspeccionar operador de texto invisible PDF (3 Tr) en flujos sin compresión
    if re.search(rb"\b3\s+Tr\b", raw_bytes):
        hidden_spans.append(
            {
                "page": 1,
                "reason": "pdf_render_mode_invisible_Tr3",
                "text": "Operador PDF '3 Tr' (texto invisible) detectado",
            }
        )

    return pages, hidden_spans, sorted(active_tokens_set), metadata, backend


_SELF_DOI_RE = re.compile(r"\b(10\.\d{4,9}/[-._;()/:A-Za-z0-9]+)\b")


def _extract_self_dois_and_strip_running_footers(pages: list[PageText]) -> tuple[list[PageText], list[str]]:
    """Extrae el DOI propio del artículo (pág. 1) y elimina encabezados/pies repetidos en páginas 2..N."""
    if not pages:
        return pages, []

    # 1. Extraer DOI propio desde página 1 (cuando existe más de 1 página o aparece antes de Referencias)
    p1_text = pages[0].text
    p1_before_refs = re.split(r"(?im)^\s*(?:references|referencias|bibliograf[ií]a)\b", p1_text, maxsplit=1)[0]
    self_dois = sorted(
        {m.group(1).rstrip(".,;:").lower() for m in _SELF_DOI_RE.finditer(p1_before_refs)}
    )

    if len(pages) < 3:
        return pages, self_dois

    # 2. Detectar líneas de encabezado/pie repetidas (top 4 / bottom 4 de >= 2 páginas)
    edge_counts: dict[str, int] = {}
    for pg in pages:
        non_empty = [ln.strip() for ln in pg.text.splitlines() if ln.strip()]
        edge_lines = set(non_empty[:4] + non_empty[-4:])
        for ln in edge_lines:
            if len(ln) <= 120:
                edge_counts[ln] = edge_counts.get(ln, 0) + 1

    repeated_edges = {ln for ln, cnt in edge_counts.items() if cnt >= 2}
    cleaned_pages: list[PageText] = [pages[0]]
    for pg in pages[1:]:
        raw_lines = pg.text.splitlines()
        out_lines: list[str] = []
        total_l = len(raw_lines)
        for idx, ln in enumerate(raw_lines):
            stripped = ln.strip()
            is_edge = idx < 5 or idx >= total_l - 5
            is_outer_edge = idx < 2 or idx >= total_l - 2
            if is_edge and stripped in repeated_edges:
                continue
            if is_outer_edge and re.match(r"^\d{1,5}$", stripped):
                continue
            # Eliminar líneas de pie de página compuestas únicamente por la URL/DOI propio del artículo
            if self_dois and is_edge:
                low_s = stripped.lower()
                if any(sdoi in low_s for sdoi in self_dois) and len(stripped) <= 100:
                    continue
            out_lines.append(ln)
        cleaned_pages.append(PageText(page_number=pg.page_number, text="\n".join(out_lines)))

    return cleaned_pages, self_dois


def _load_docx(
    path: Path,
    *,
    max_ratio: float,
    max_uncompressed_mb: float,
) -> tuple[list[PageText], list[ManuscriptTable], list[dict[str, Any]], list[str], dict[str, Any]]:
    """Cargador endurecido DOCX: anti-zip-bomb, anti-path-traversal, defusedxml anti-XXE y texto blanco."""
    vba_macros = validate_zip_safety(
        path,
        max_ratio=max_ratio,
        max_uncompressed_mb=max_uncompressed_mb,
    )

    hidden_spans: list[dict[str, Any]] = []
    paragraphs: list[str] = []
    tables: list[ManuscriptTable] = []
    metadata: dict[str, Any] = {}

    w_ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

    with zipfile.ZipFile(path, "r") as zf:
        xml_names = sorted(n for n in zf.namelist() if n.lower().endswith(".xml") or n.lower().endswith(".rels"))
        # Validar TODOS los XML con defusedxml (SEC-04 anti-XXE)
        parsed_docs: dict[str, Any] = {}
        for xml_name in xml_names:
            raw_xml = zf.read(xml_name)
            parsed_docs[xml_name] = parse_xml_safe(raw_xml)

        if "docProps/core.xml" in parsed_docs:
            core_root = parsed_docs["docProps/core.xml"]
            for elem in core_root.iter():
                tag_local = elem.tag.split("}")[-1]
                if elem.text and elem.text.strip():
                    metadata[tag_local] = elem.text.strip()

        doc_root = parsed_docs.get("word/document.xml")
        if doc_root is not None:
            body = doc_root.find(f"{w_ns}body")
            if body is not None:
                for child in body:
                    if child.tag == f"{w_ns}p":
                        p_parts: list[str] = []
                        for run in child.findall(f".//{w_ns}r"):
                            r_text = "".join(t.text or "" for t in run.findall(f"{w_ns}t"))
                            if not r_text:
                                continue
                            p_parts.append(r_text)
                            rpr = run.find(f"{w_ns}rPr")
                            if rpr is not None:
                                color_el = rpr.find(f"{w_ns}color")
                                vanish_el = rpr.find(f"{w_ns}vanish")
                                sz_el = rpr.find(f"{w_ns}sz")
                                if color_el is not None:
                                    val = str(color_el.attrib.get(f"{w_ns}val", "")).upper()
                                    if val == "FFFFFF":
                                        hidden_spans.append(
                                            {
                                                "page": 1,
                                                "reason": "docx_texto_blanco",
                                                "text": r_text.strip(),
                                            }
                                        )
                                if vanish_el is not None:
                                    hidden_spans.append(
                                        {
                                            "page": 1,
                                            "reason": "docx_texto_vanish",
                                            "text": r_text.strip(),
                                        }
                                    )
                                if sz_el is not None:
                                    try:
                                        # En OOXML w:sz viene en medios puntos (4 = 2pt)
                                        half_pts = int(sz_el.attrib.get(f"{w_ns}val", "20"))
                                        if half_pts < 4:
                                            hidden_spans.append(
                                                {
                                                    "page": 1,
                                                    "reason": f"docx_micro_fuente_{half_pts / 2.0:.1f}pt",
                                                    "text": r_text.strip(),
                                                }
                                            )
                                    except ValueError:
                                        pass
                        line_str = "".join(p_parts).strip()
                        if line_str:
                            paragraphs.append(line_str)
                    elif child.tag == f"{w_ns}tbl":
                        tbl_rows: list[list[str]] = []
                        for tr in child.findall(f"{w_ns}tr"):
                            row_cells: list[str] = []
                            for tc in tr.findall(f"{w_ns}tc"):
                                cell_text = "".join(
                                    t.text or "" for t in tc.findall(f".//{w_ns}t")
                                ).strip()
                                row_cells.append(cell_text)
                            if any(row_cells):
                                tbl_rows.append(row_cells)
                        if tbl_rows:
                            caption = paragraphs[-1] if paragraphs else f"Table {len(tables) + 1}"
                            tables.append(
                                ManuscriptTable(
                                    caption=caption,
                                    headers=tbl_rows[0],
                                    rows=tbl_rows[1:],
                                    page=1,
                                )
                            )

    full_text = "\n".join(paragraphs)
    return [PageText(page_number=1, text=full_text)], tables, hidden_spans, vba_macros, metadata


def _load_csv_dataset(path: Path) -> TabularDataset:
    """Carga CSV/TSV preservando celdas crudas y detectando/saneando CSV formula injection."""
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    sample = raw_text[:4096]
    if path.suffix.lower() == ".tsv":
        delimiter = "\t"
    else:
        # Detección determinística de delimitador
        counts = {d: sample.count(d) for d in (",", ";", "\t")}
        delimiter = max(sorted(counts.keys()), key=lambda d: counts[d])
        if counts[delimiter] == 0:
            delimiter = ","

    reader = csv.reader(io.StringIO(raw_text), delimiter=delimiter)
    all_rows = [row for row in reader if any(cell.strip() for cell in row)]
    if not all_rows:
        return TabularDataset(name=path.name, path=path, columns=[], raw_rows=[], sanitized_rows=[])

    columns = [c.strip() for c in all_rows[0]]
    raw_rows = all_rows[1:]
    sanitized_rows: list[list[str]] = []
    formula_cells: list[tuple[int, str, str]] = []

    for r_idx, row in enumerate(raw_rows, start=2):
        san_row: list[str] = []
        for c_idx, cell in enumerate(row):
            col_name = columns[c_idx] if c_idx < len(columns) else f"col_{c_idx}"
            if is_csv_formula_injection(cell):
                formula_cells.append((r_idx, col_name, cell))
            san_row.append(sanitize_csv_cell(cell))
        sanitized_rows.append(san_row)

    return TabularDataset(
        name=path.name,
        path=path,
        columns=columns,
        raw_rows=raw_rows,
        sanitized_rows=sanitized_rows,
        formula_injection_cells=formula_cells,
    )


def load_package(
    input_path: Path,
    *,
    config: dict[str, Any],
    forced_lang: str = "auto",
    max_size_mb: int | None = None,
    prefer_pypdf: bool = False,
) -> LoadedPackage:
    """Carga de forma segura un archivo individual o una carpeta completa de envío."""
    if not input_path.exists():
        raise FileNotFoundError(f"Ruta de entrada no existe: {input_path}")

    ingest_cfg = config.get("ingest", {})
    size_limit_mb = max_size_mb if max_size_mb is not None else int(ingest_cfg.get("max_size_mb", 50))
    min_chars = int(ingest_cfg.get("min_chars_per_page_ocr", 50))
    zip_max_ratio = float(ingest_cfg.get("zip_max_ratio", 100))
    zip_max_uncompressed_mb = float(ingest_cfg.get("zip_max_uncompressed_mb", 200))

    if input_path.is_dir():
        all_files = sorted(
            [p for p in input_path.rglob("*") if p.is_file() or p.is_symlink()],
            key=lambda p: p.as_posix(),
        )
        for candidate in all_files:
            validate_safe_path(input_path, candidate)
        all_files = [p for p in all_files if p.is_file()]
    else:
        all_files = [input_path]

    if not all_files:
        raise ValueError(f"No se encontraron archivos en: {input_path}")

    total_bytes = sum(p.stat().st_size for p in all_files)
    if total_bytes > size_limit_mb * 1024 * 1024:
        raise SecurityError(
            "SEC-04",
            f"Tamaño total de entrada ({total_bytes / (1024 * 1024):.2f} MB) excede --max-size-mb={size_limit_mb}.",
        )

    manuscript_candidates = [p for p in all_files if p.suffix.lower() in SUPPORTED_MANUSCRIPT_EXTS]
    if not manuscript_candidates:
        raise ValueError(
            f"No se encontró un manuscrito soportado ({sorted(SUPPORTED_MANUSCRIPT_EXTS)}) en {input_path}"
        )

    # Prioriza archivo llamado manuscript/manuscrito/main o el archivo de mayor prioridad determinística
    def _ms_priority(p: Path) -> tuple[int, int, str]:
        name_l = p.stem.lower()
        is_main = 0 if any(k in name_l for k in ("manuscript", "manuscrito", "main", "paper", "article")) else 1
        ext_order = {".pdf": 0, ".docx": 1, ".md": 2, ".txt": 3}.get(p.suffix.lower(), 4)
        return (is_main, ext_order, p.as_posix())

    manuscript_path = sorted(manuscript_candidates, key=_ms_priority)[0]
    ext = manuscript_path.suffix.lower()

    pdf_backend: str | None = None
    hidden_spans: list[dict[str, Any]] = []
    pdf_active_tokens: list[str] = []
    vba_macros: list[str] = []
    file_metadata: dict[str, Any] = {}
    manuscript_tables: list[ManuscriptTable] = []

    self_dois: list[str] = []
    if ext == ".pdf":
        pages, hidden_spans, pdf_active_tokens, file_metadata, pdf_backend = _load_pdf(
            manuscript_path,
            min_chars_per_page=min_chars,
            prefer_pypdf=prefer_pypdf,
        )
        pages, self_dois = _extract_self_dois_and_strip_running_footers(pages)
    elif ext == ".docx":
        pages, manuscript_tables, hidden_spans, vba_macros, file_metadata = _load_docx(
            manuscript_path,
            max_ratio=zip_max_ratio,
            max_uncompressed_mb=zip_max_uncompressed_mb,
        )
    else:
        raw_text = manuscript_path.read_text(encoding="utf-8", errors="replace")
        # Soporta saltos de página explícitos (\f) para pruebas multi-página
        raw_pages = raw_text.split("\f")
        pages = [PageText(page_number=i + 1, text=pg) for i, pg in enumerate(raw_pages)]
        manuscript_tables = _extract_markdown_tables(raw_text)

    full_text = "\n\n".join(p.text for p in pages)
    if ext == ".pdf" and not manuscript_tables:
        manuscript_tables = _extract_markdown_tables(full_text)

    total_chars = sum(len(re.sub(r"\s+", "", p.text)) for p in pages)
    avg_chars = total_chars / max(len(pages), 1)
    is_scanned_pdf = ext == ".pdf" and avg_chars < min_chars

    language = detect_language(full_text, forced_lang=forced_lang)
    sections = split_sections(full_text)

    if not self_dois:
        header_blob = sections.get("header", "")[:1500]
        for m_doi in re.finditer(r"\b(10\.\d{4,9}/[-._;()/:A-Za-z0-9]+)\b", header_blob):
            cand = m_doi.group(1).rstrip(".,;:")
            if cand.lower() not in {d.lower() for d in self_dois}:
                self_dois.append(cand)
    # Descartar prefijos truncados (ej. '10.1371/journal' cuando existe '10.1371/journal.pone.0304960')
    if len(self_dois) > 1:
        self_dois = [
            d for d in self_dois
            if not any(other != d and other.lower().startswith(d.lower() + ".") for other in self_dois)
        ]

    tabular_datasets: list[TabularDataset] = []
    scripts: list[ScriptFile] = []
    supplementary_files: list[str] = []
    root = input_path if input_path.is_dir() else input_path.parent

    for fpath in all_files:
        if fpath == manuscript_path:
            continue
        rel_name = fpath.relative_to(root).as_posix()
        supplementary_files.append(rel_name)
        fext = fpath.suffix.lower()
        if fext in SUPPORTED_TABULAR_EXTS:
            tabular_datasets.append(_load_csv_dataset(fpath))
        elif fext in SUPPORTED_SCRIPT_EXTS:
            scripts.append(
                ScriptFile(
                    name=rel_name,
                    path=fpath,
                    language="python" if fext == ".py" else "r",
                    content=fpath.read_text(encoding="utf-8", errors="replace"),
                )
            )
        elif fext == ".xml":
            parse_xml_safe(fpath.read_bytes())

    return LoadedPackage(
        input_root=input_path,
        manuscript_path=manuscript_path,
        manuscript_name=manuscript_path.name,
        file_format=ext.lstrip("."),
        pdf_backend=pdf_backend,
        pages=pages,
        full_text=full_text,
        language=language,
        is_scanned_pdf=is_scanned_pdf,
        avg_chars_per_page=avg_chars,
        sections=sections,
        manuscript_tables=manuscript_tables,
        tabular_datasets=tabular_datasets,
        scripts=scripts,
        supplementary_files=sorted(supplementary_files),
        all_input_files=all_files,
        hidden_text_spans=hidden_spans,
        pdf_active_tokens=pdf_active_tokens,
        vba_macros=vba_macros,
        file_metadata=file_metadata,
        self_dois=self_dois,
    )
