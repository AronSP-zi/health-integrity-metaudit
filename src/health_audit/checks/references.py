"""Familia 6 — Referencias (artículos, libros, datasets, literatura gris) y artículos zombies (REF-01..03)."""

from __future__ import annotations

import concurrent.futures
import gzip
import html
import json
import re
import time
from dataclasses import dataclass
from datetime import date, datetime, timezone
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any
from urllib.parse import quote

from health_audit.ingest.anonymizer import IsolatedIdentityLane, strip_diacritics
from health_audit.ingest.loader import LoadedPackage
from health_audit.ingest.security import CircuitOpenError, SafeHttpClient, SecurityError
from health_audit.models import (
    Certainty,
    FamilyCode,
    Finding,
    Maturity,
    PatternClass,
    RuleNotVerified,
    Severity,
    make_finding,
)

from health_audit.paths import get_resources_dir

RETRACTION_SNAPSHOT_PATH = get_resources_dir() / "retraction_watch_snapshot.json"

_DOI_RE = re.compile(r"\b(10\.\d{4,9}/[-._;()/:A-Za-z0-9]+)\b")
_EDITORIAL_BACKMATTER_WORDS = (
    "Correspondence|Acknowledgements?|Funding|Author|Publisher|Reprints|Open|Supplementary|"
    "Note|Copyright|Competing|Ethics|Data|Code|Received|Accepted|Published|PMID|PMCID|Availability"
)
_DOI_LINEWRAP_RE = re.compile(
    rf"(10\.\d{{4,9}}/[^\s]+?[-./_])\s*\n\s*"
    rf"(?!\d+[\.\)][ \t])(?!\[\d+\])(?!(?:{_EDITORIAL_BACKMATTER_WORDS})\b)"
    rf"(\d{{2,}}[A-Za-z0-9._/-]*\.?|[a-z][A-Za-z0-9._/-]{{2,}}\.?|[A-Z][A-Z0-9._/-]{{2,}}\.?)"
)
_ISBN_RE = re.compile(r"\bISBN(?:-1[03])?\s*:?\s*([0-9Xx\- ]{10,20})\b", re.IGNORECASE)
_YEAR_RE = re.compile(r"\b((?:19|20)\d{2})\b")


# ---------------------------------------------------------------------------
# Validadores sintácticos y aritméticos reales (DOI, ISBN-10, ISBN-13, Levenshtein)
# ---------------------------------------------------------------------------

def clean_doi(raw_doi: str) -> str:
    """Limpia puntuación final y palabras editoriales pegadas a un DOI preservando paréntesis balanceados."""
    doi = re.sub(r"[\u200b\u200c\u200d\ufeff]", "", raw_doi).strip()
    doi = re.sub(rf"\.(?:{_EDITORIAL_BACKMATTER_WORDS})$", "", doi, flags=re.IGNORECASE)
    doi = doi.rstrip(".,;:")
    while doi.endswith(")") and doi.count(")") > doi.count("("):
        doi = doi[:-1]
    return doi


def validate_doi_syntax(doi: str) -> bool:
    cleaned = clean_doi(doi)
    return bool(re.match(r"^10\.\d{4,9}/[-._;()/:A-Za-z0-9]+$", cleaned))


def validate_isbn10(isbn: str) -> bool:
    """Valida ISBN-10 mediante suma ponderada módulo 11."""
    digits = re.sub(r"[^0-9Xx]", "", isbn).upper()
    if len(digits) != 10 or not digits[:9].isdigit():
        return False
    total = 0
    for idx in range(9):
        total += (10 - idx) * int(digits[idx])
    last = 10 if digits[9] == "X" else int(digits[9])
    total += last
    return total % 11 == 0


def validate_isbn13(isbn: str) -> bool:
    """Valida ISBN-13 mediante dígito verificador EAN-13 (pesos 1 y 3 módulo 10)."""
    digits = re.sub(r"[^0-9]", "", isbn)
    if len(digits) != 13 or not digits.isdigit():
        return False
    if not (digits.startswith("978") or digits.startswith("979")):
        return False
    total = sum(int(ch) * (1 if idx % 2 == 0 else 3) for idx, ch in enumerate(digits[:12]))
    expected = (10 - (total % 10)) % 10
    return int(digits[12]) == expected


def validate_isbn(isbn: str) -> tuple[bool, str]:
    """Retorna (es_valido, tipo) donde tipo es 'ISBN-10', 'ISBN-13' o 'INVALID'."""
    raw = re.sub(r"[^0-9Xx]", "", isbn).upper()
    if len(raw) == 10:
        return validate_isbn10(raw), "ISBN-10"
    if len(raw) == 13:
        return validate_isbn13(raw), "ISBN-13"
    return False, "INVALID"


def levenshtein_distance(a: str, b: str) -> int:
    """Distancia de edición exacta de Levenshtein (programación dinámica)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
        prev = curr
    return prev[-1]


@dataclass
class ParsedReference:
    index: int
    raw: str
    first_author_surname: str
    year: int | None
    title: str
    doi: str | None
    isbn: str | None


def parse_references(
    references_text: str,
    self_dois: list[str] | None = None,
) -> list[ParsedReference]:
    """Parsea entradas bibliográficas numeradas o por párrafo, reuniendo DOIs partidos y filtrando pies con self-DOI."""
    if not references_text.strip():
        return []

    # Unir saltos de línea marcados explícitamente con zero-width space (\u200b\n en Nature/eLife)
    # o soft-hyphen (\u00ad\n en PLOS/eLife, p. ej. "10.1001/jamanetworko\xad\npen.2021.3587"),
    # sin fusionar nunca cuando la línea siguiente inicia una nueva referencia numerada (ej. "\n\t46.\t")
    cleaned_raw = re.sub(r"[\u200b\u00ad][ \t]*\r?\n(?![ \t]*\[?[1-9]\d{0,2}\]?[\.\)](?:\s|$))[ \t]*", "", references_text)
    # Eliminar caracteres invisibles / soft-hyphens restantes antes de unir DOIs partidos
    cleaned_raw = re.sub(r"[\u200b\u200c\u200d\ufeff\u00ad]", "", cleaned_raw)
    # Reunir DOIs partidos por salto de línea en PDFs de doble columna (con delimitador o corte a mitad de palabra)
    normalized_text = _DOI_LINEWRAP_RE.sub(r"\1\2", cleaned_raw)
    normalized_text = re.sub(
        r"(https?://doi\.org/10\.\d{4,9}/[A-Za-z0-9._/()\-]+)[ \t]*\r?\n[ \t]*([a-z0-9]{2,}\.[A-Za-z0-9._/\-]+)",
        r"\1\2",
        normalized_text,
    )
    self_doi_set = {d.strip().lower() for d in (self_dois or []) if d.strip()}

    backmatter_cutoff_re = re.compile(
        r"^(?:Publisher[’']s\s+note|Correspondence\s+and\s+requests\s+for\s+materials|"
        r"Reprints\s+and\s+permission\s+information|Open\s+Access\s+This\s+article\s+is\s+licensed)\b",
        re.IGNORECASE,
    )

    lines = [ln.strip() for ln in normalized_text.splitlines() if ln.strip()]
    # Quitar líneas de pie/encabezado editorial que contienen el propio DOI o paginación ("PLOS ONE", "eLife", "Frontiers")
    running_header_re = re.compile(
        r"^(?:PLOS\s+ONE|Page\s+\d+\s+of\s+\d+|\d+\s+of\s+\d+|\d+\s*/\s*\d+|\d{1,3}|"
        r"Research\s+article\b.*|eLife\s+\d{4};\d+:.*|"
        r"Frontiers\s+in\s+[A-Za-z\s]+|frontiersin\.org|"
        r"[A-Z][a-zA-Z'\-]+\s+et\s+al\.|"
        r"[A-Z][a-zA-Z-]+\s+et\s+al\.\s+[^(\n]{3,60}\((?:19|20)\d{2}\)\s+\d+:\d+|"
        r"[A-Z][a-zA-Z-]+\s+et\s+al\.\s+eLife\s+\d{4};.*|"
        r"https?://doi\.org/\S+\s+PLOS\s+ONE)$",
        re.IGNORECASE,
    )
    filtered_lines: list[str] = []
    for ln in lines:
        if backmatter_cutoff_re.match(ln):
            break
        if self_doi_set and any(sd in ln.lower() for sd in self_doi_set) and len(ln) <= 160:
            continue
        if running_header_re.match(ln) and len(ln) <= 120:
            continue
        filtered_lines.append(ln)
    lines = filtered_lines

    # Quitar encabezado "References" / "Referencias"
    if lines and re.match(r"^(?:#+\s*)?(?:references|referencias|bibliograf[ií]a)\b", lines[0], re.IGNORECASE):
        lines = lines[1:]

    # Soportar tanto numeración en línea ("1. Author...") como numeración en línea propia (PLOS ONE: "157.\nGautret P...")
    # Exigir 1..999 (1 a 3 dígitos) para no confundir años sueltos como "2020." con números de referencia.
    inline_start_re = re.compile(r"^(?:\[([1-9]\d{0,2})\]|([1-9]\d{0,2})[\.\)])\s+")
    standalone_num_re = re.compile(r"^(?:\[([1-9]\d{0,2})\]|([1-9]\d{0,2})[\.\)])$")
    any_num_start_re = re.compile(r"^(?:\[([1-9]\d{0,2})\]|([1-9]\d{0,2})[\.\)])(?:\s+|$)")
    non_author_after_num_re = re.compile(r"^(?:https?://|doi\s*:|pmid\s*:|\(|\[|\d)", re.IGNORECASE)
    author_start_re = re.compile(r"^[A-Za-zÁÉÍÓÚáéíóúÑñÜü]{2,}")

    # Determinar de forma robusta si la bibliografía es realmente numerada (evita que 1 línea suelta en Frontiers/eLife
    # desactive el segmentador autor-año sin numerar y fusione 150 referencias en una sola entrada)
    valid_numbered_count = 0
    for idx_chk, ln_chk in enumerate(lines):
        if standalone_num_re.match(ln_chk):
            nxt = lines[idx_chk + 1] if idx_chk + 1 < len(lines) else ""
            if nxt and author_start_re.match(nxt) and not non_author_after_num_re.match(nxt):
                valid_numbered_count += 1
        elif inline_start_re.match(ln_chk):
            rest_chk = inline_start_re.sub("", ln_chk).strip()
            if rest_chk and author_start_re.match(rest_chk) and not non_author_after_num_re.match(rest_chk):
                valid_numbered_count += 1
    has_numbered_entries = (valid_numbered_count >= 3) or (valid_numbered_count >= 1 and len(lines) <= 25)

    # Patrones para bibliografías autor-año sin numerar (eLife, Frontiers, APA, Harvard)
    unnumbered_author_start_re = re.compile(
        r"^(?:(?:de|da|del|van|von|der|la|le|du|di)\s+)?"
        r"[A-ZÁÉÍÓÚÑ][A-Za-zÁÉÍÓÚáéíóúÑñÜü'\-]{1,28}"
        r"(?:,\s+[A-Z]\.|\s+[A-Z]{1,3}(?:,|\.|(?:\s+(?:19|20)\d{2}[a-z]?\b))|\s+et\s+al\.)"
    )
    entry_end_signal_re = re.compile(
        r"(?:doi\s*:\s*10\.|https?://doi\.org/10\.|PMID\s*:\s*\d+|PMCID\s*:\s*PMC\d+|\[CrossRef\]|\[PubMed\])",
        re.IGNORECASE,
    )
    continuation_line_re = re.compile(
        r"^(?:doi\s*:|https?://|PMID\s*:|PMCID\s*:|\[CrossRef\]|\[PubMed\]|[a-z0-9(\[])",
        re.IGNORECASE,
    )

    entries: list[str] = []
    current_buf: list[str] = []
    last_ref_num = 0

    for line_idx, ln in enumerate(lines):
        is_valid_new_ref = False
        if has_numbered_entries:
            m_standalone = standalone_num_re.match(ln)
            m_inline = inline_start_re.match(ln) if not m_standalone else None
            m_num = m_standalone or m_inline
            if m_num:
                cand_num = int(m_num.group(1) or m_num.group(2))
                prev_ln = current_buf[-1] if current_buf else ""
                prev_ends_range = bool(prev_ln and re.search(r"[–—\-:,]$", prev_ln.strip()))

                if prev_ends_range:
                    # Continuación de rango de páginas (ej. "Nature 493, 674–\n678. https://...")
                    is_valid_new_ref = False
                elif m_inline:
                    rest = inline_start_re.sub("", ln).strip()
                    if not rest or non_author_after_num_re.match(rest):
                        is_valid_new_ref = False
                    elif last_ref_num > 0 and cand_num > last_ref_num + 5 and not author_start_re.match(rest):
                        is_valid_new_ref = False
                    else:
                        is_valid_new_ref = True
                else:
                    # Número solo en su línea ("157." o número de página huérfano "549.")
                    next_ln = lines[line_idx + 1] if line_idx + 1 < len(lines) else ""
                    if not next_ln or non_author_after_num_re.match(next_ln):
                        is_valid_new_ref = False
                    elif last_ref_num > 0 and cand_num > last_ref_num + 5 and (cand_num > 350 or not author_start_re.match(next_ln)):
                        is_valid_new_ref = False
                    else:
                        is_valid_new_ref = True

                if is_valid_new_ref:
                    last_ref_num = cand_num

        if is_valid_new_ref:
            if current_buf:
                entries.append(" ".join(current_buf).strip())
            current_buf = [ln]
        elif not current_buf:
            current_buf = [ln]
        elif not has_numbered_entries:
            prev_ln = current_buf[-1]
            joined_buf = " ".join(current_buf)
            prev_ended_ref = bool(entry_end_signal_re.search(prev_ln)) and not bool(continuation_line_re.match(ln))
            looks_new_author = bool(unnumbered_author_start_re.match(ln))
            buf_has_year = bool(_YEAR_RE.search(joined_buf))
            buf_has_end = bool(entry_end_signal_re.search(joined_buf))
            # También cubrir entradas sintéticas cortas sin iniciales (p. ej. "Smith 2020. Title.")
            short_new_ref = (
                buf_has_year
                and prev_ln.endswith(".")
                and bool(re.match(r"^[A-ZÁÉÍÓÚÑ][a-zA-Záéíóúñü'\-]{1,24}\b", ln))
                and bool(_YEAR_RE.search(ln))
                and not bool(continuation_line_re.match(ln))
            )
            if prev_ended_ref or (looks_new_author and buf_has_year and (len(joined_buf) >= 55 or buf_has_end)) or short_new_ref:
                entries.append(joined_buf.strip())
                current_buf = [ln]
            else:
                current_buf.append(ln)
        else:
            current_buf.append(ln)
    if current_buf:
        entries.append(" ".join(current_buf).strip())

    parsed: list[ParsedReference] = []
    for seq_idx, raw in enumerate(entries, start=1):
        num_m = any_num_start_re.match(raw)
        explicit_idx = int(num_m.group(1) or num_m.group(2)) if num_m else seq_idx
        body = any_num_start_re.sub("", raw).strip()
        # Reconstruir palabras partidas por guion al final de línea ("COVID- 19" / "Antimi- crob")
        body = re.sub(r"([A-Za-z])-\s+([A-Za-z0-9])", r"\1\2", body)

        doi: str | None = None
        for doi_m in _DOI_RE.finditer(body):
            cand = clean_doi(doi_m.group(1))
            cand_l = cand.lower()
            if any(cand_l == sd or cand_l.startswith(sd + ".") for sd in self_doi_set):
                continue
            doi = cand
            break

        isbn_m = _ISBN_RE.search(body)
        isbn = isbn_m.group(1).strip() if isbn_m else None

        year_m = _YEAR_RE.search(body)
        year = int(year_m.group(1)) if year_m else None

        first_author_m = re.match(r"^([A-Za-zÁÉÍÓÚáéíóúÑñÜü'-]{2,})", body)
        first_author = strip_diacritics(first_author_m.group(1)).lower() if first_author_m else ""

        title = _extract_ref_title(body)

        parsed.append(
            ParsedReference(
                index=explicit_idx,
                raw=raw,
                first_author_surname=first_author,
                year=year,
                title=title,
                doi=doi,
                isbn=isbn,
            )
        )
    return parsed


def _extract_ref_title(body: str) -> str:
    # Limpiar URLs (incluidas entre <...>), DOIs y PMIDs para evitar extraer fragmentos como 'org/10'
    cleaned = re.sub(r"<\s*https?://[^>]+>", "", body)
    cleaned = re.sub(r"https?://\S+", "", cleaned)
    cleaned = re.sub(r"\b(?:doi|PMID|PMCID)\s*:?\s*\S+", "", cleaned, flags=re.IGNORECASE).strip()

    # Patrón APA: Author (2020). Title here. Journal...
    m_apa = re.search(r"\(\s*(?:19|20)\d{2}[a-z]?\s*\)\.\s*([^.]+)\.", cleaned)
    if m_apa and len(m_apa.group(1).strip()) >= 8:
        return m_apa.group(1).strip()

    # Patrón Nature/Springer con iniciales con punto:
    # "Percie du Sert, N. et al. The ARRIVE guidelines 2.0: ... PLoS Biol..."
    # "de Vries, L. E., ... & Verhaagen, J. The concept of resilience... Mol. Neurodegener..."
    m_nat_etal = re.search(r"\bet\s+al\.\s+(.+)", cleaned, re.IGNORECASE)
    if m_nat_etal:
        after_authors = m_nat_etal.group(1).strip()
    else:
        m_nat_amp = re.search(r"&\s+[A-ZÁÉÍÓÚÑ][A-Za-zÁÉÍÓÚáéíóúÑñ'-]+,\s*(?:[A-Z]\.\s*)+(.+)", cleaned)
        if m_nat_amp:
            after_authors = m_nat_amp.group(1).strip()
        else:
            # Patrón con un único autor estilo Nature ("Yu, G. enrichplot: ...")
            m_nat_single = re.match(r"^[A-ZÁÉÍÓÚÑ][A-Za-zÁÉÍÓÚáéíóúÑñ'-]+(?:\s+[a-z]{2,3}\s+[A-Z][a-z]+)?,\s*(?:[A-Z]\.\s*)+(.+)", cleaned)
            after_authors = m_nat_single.group(1).strip() if m_nat_single else ""

    if after_authors:
        # No dividir por puntos decimales dentro de versiones (ej. "ARRIVE guidelines 2.0:")
        m_sent = re.match(r"^(.+?)(?:\.(?:\s|$)|$)", re.sub(r"(\d)\.(\d)", r"\1§\2", after_authors))
        if m_sent:
            cand = m_sent.group(1).replace("§", ".").strip(" ,;:")
            if len(cand) >= 6:
                return cand

    # Patrón Vancouver estándar: Author AB, Author CD. Title here. Journal. 2020;...
    protected = re.sub(r"(\d)\.(\d)", r"\1§\2", cleaned)
    parts = [p.replace("§", ".").strip() for p in protected.split(".") if p.strip()]
    if len(parts) >= 2:
        for seg in parts[1:]:
            if re.match(r"^(?:19|20)\d{2}\b", seg):
                continue
            if len(seg) >= 12:
                return seg
        return parts[1]
    return cleaned[:160]


def _read_json_or_gzip(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b" or path.suffix.lower() == ".gz":
        text = gzip.decompress(raw).decode("utf-8")
    else:
        text = raw.decode("utf-8")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"Índice Retraction Watch inválido en {path}: raíz JSON no es un objeto.")
    return data


def _load_retraction_snapshot(
    rw_index_path: Path | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Carga el índice Retraction Watch (externo .json/.json.gz si existe; fallback a semilla local)."""
    data: dict[str, Any] | None = None
    loaded_from_external = False
    if rw_index_path is not None and rw_index_path.is_file():
        data = _read_json_or_gzip(rw_index_path)
        loaded_from_external = True
    if data is None:
        data = json.loads((get_resources_dir() / "retraction_watch_snapshot.json").read_text(encoding="utf-8"))

    raw_meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    by_doi: dict[str, dict[str, Any]] = {}
    all_by_doi: dict[str, dict[str, Any]] = {}
    records: list[dict[str, Any]] = []

    if isinstance(data.get("dois"), dict):
        dois_map: dict[str, Any] = data["dois"]
        for raw_doi, entry in dois_map.items():
            if not isinstance(entry, dict):
                continue
            doi = str(raw_doi).strip().lower()
            if not doi:
                continue
            status = str(entry.get("status", "RETRACTED")).strip().upper()
            normalized_entry: dict[str, Any] = {
                "doi": doi,
                "title": str(entry.get("title") or ""),
                "retraction_date": str(entry.get("date") or entry.get("retraction_date") or ""),
                "date": str(entry.get("date") or entry.get("retraction_date") or ""),
                "reason": str(entry.get("reason") or ("Retracted" if status == "RETRACTED" else "")),
                "status": status,
                "notices": list(entry.get("notices") or []) if isinstance(entry.get("notices"), list) else [],
                "source": str(raw_meta.get("source") or "Retraction Watch Index"),
            }
            all_by_doi[doi] = normalized_entry
            # Un Reinstatement posterior a Retraction nunca se marca como retractado activo
            if status != "RETRACTED":
                continue
            by_doi[doi] = normalized_entry
        is_full_index = loaded_from_external and (
            str(raw_meta.get("scope", "")) == "full-retraction-watch-index" or len(dois_map) >= 1000
        )
        meta = {
            "is_full_index": is_full_index,
            "scope": str(raw_meta.get("scope") or ("full-retraction-watch-index" if is_full_index else "external-index")),
            "version": str(raw_meta.get("version") or "external"),
            "snapshot_date": str(raw_meta.get("snapshot_date") or ""),
            "unique_dois": int(raw_meta.get("unique_dois") or len(dois_map)),
            "retracted_count": len(by_doi),
            "source": str(raw_meta.get("source") or "Retraction Watch Index"),
            "all_by_doi": all_by_doi,
        }
        return by_doi, records, meta

    raw_records = data.get("records", [])
    if isinstance(raw_records, list):
        for rec in raw_records:
            if not isinstance(rec, dict):
                continue
            status = str(rec.get("status", "RETRACTED")).strip().upper()
            doi = str(rec.get("doi", "")).strip().lower()
            if doi:
                all_by_doi[doi] = {
                    "doi": doi,
                    "title": str(rec.get("title") or ""),
                    "retraction_date": str(rec.get("retraction_date") or rec.get("date") or ""),
                    "date": str(rec.get("retraction_date") or rec.get("date") or ""),
                    "reason": str(rec.get("reason") or ""),
                    "status": status,
                    "notices": list(rec.get("notices") or []) if isinstance(rec.get("notices"), list) else [],
                    "source": str(raw_meta.get("source") or "Retraction Watch Curated Seed"),
                }
            if status != "RETRACTED":
                continue
            records.append(rec)
            if doi:
                by_doi[doi] = rec

    is_full_index = loaded_from_external and (
        str(raw_meta.get("scope", "")) == "full-retraction-watch-index" or len(by_doi) >= 1000
    )
    meta = {
        "is_full_index": is_full_index,
        "scope": str(raw_meta.get("scope") or "curated-seed"),
        "version": str(raw_meta.get("version") or "curated-seed"),
        "snapshot_date": str(raw_meta.get("snapshot_date") or ""),
        "unique_dois": len(by_doi),
        "retracted_count": len(by_doi),
        "source": str(raw_meta.get("source") or "Retraction Watch Curated Seed"),
        "all_by_doi": all_by_doi,
    }
    return by_doi, records, meta


def _split_sentences(text: str) -> list[str]:
    cleaned = re.sub(r"\s+", " ", text).strip()
    if not cleaned:
        return []
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", cleaned) if s.strip()]


_RETRACTION_CONTEXT_CRITIQUE_RE = re.compile(
    r"\b(?:retracted|retractado|retractada|retraction|retractaci[oó]n|withdrawn|retirado|fraudulent|fraudulento|"
    r"discredited|desacreditado|subsequently\s+retracted|posteriormente\s+retractad[oa]|excluded\s+due\s+to\s+retraction|"
    r"excluido\s+por\s+retractaci[oó]n)\b",
    re.IGNORECASE,
)

_AFFIRMATIVE_SUPPORT_RE = re.compile(
    r"\b(?:demonstrated|showed|confirmed|supports?|consistent\s+with|evidence\s+from|according\s+to|included\s+in|"
    r"demostr[oó]|mostr[oó]|confirm[oó]|respalda|concuerda\s+con|seg[uú]n|evidencia\s+de|incluido\s+en)\b",
    re.IGNORECASE,
)


def _format_date_parts(date_obj: Any) -> str:
    if not isinstance(date_obj, dict):
        return ""
    parts = date_obj.get("date-parts") or []
    if parts and isinstance(parts[0], list) and parts[0]:
        nums = [int(x) for x in parts[0][:3] if isinstance(x, int)]
        if len(nums) == 3:
            return f"{nums[0]:04d}-{nums[1]:02d}-{nums[2]:02d}"
        if len(nums) == 2:
            return f"{nums[0]:04d}-{nums[1]:02d}-01"
        if len(nums) == 1:
            return f"{nums[0]:04d}-01-01"
    return ""


def extract_crossref_retraction_info(msg: dict[str, Any], fallback_doi: str = "") -> dict[str, Any] | None:
    """Detecta avisos formales de retractación en Crossref (`updated-by`, `update-to`, `relation.is-retracted-by`, título)."""
    doi = str(msg.get("DOI") or fallback_doi).strip()
    titles = msg.get("title") or []
    title = str(titles[0]) if titles else ""

    for field in ("updated-by", "update-to"):
        for item in msg.get(field) or []:
            if not isinstance(item, dict):
                continue
            kind = f"{item.get('type', '')} {item.get('label', '')}".lower()
            if "retract" in kind or "withdraw" in kind:
                notice_doi = str(item.get("DOI") or "").strip()
                ret_date = _format_date_parts(item.get("updated"))
                src = str(item.get("source") or "crossref")
                reason = f"Crossref {field} ({src}; aviso DOI: {notice_doi})" if notice_doi else f"Crossref {field} ({src})"
                return {
                    "doi": doi,
                    "title": title,
                    "retraction_date": ret_date,
                    "reason": reason,
                    "source": "Crossref",
                }

    rel = msg.get("relation") or {}
    if isinstance(rel, dict):
        retracted_by = rel.get("is-retracted-by") or []
        if isinstance(retracted_by, list) and retracted_by:
            notice_id = str((retracted_by[0] or {}).get("id", "")) if isinstance(retracted_by[0], dict) else ""
            return {
                "doi": doi,
                "title": title,
                "retraction_date": "",
                "reason": f"Crossref relation is-retracted-by ({notice_id})" if notice_id else "Crossref relation is-retracted-by",
                "source": "Crossref",
            }

    if re.match(r"^\s*(?:RETRACTED|WITHDRAWN)\s*:", title, re.IGNORECASE):
        return {
            "doi": doi,
            "title": title,
            "retraction_date": "",
            "reason": "Crossref title marked RETRACTED/WITHDRAWN",
            "source": "Crossref",
        }

    return None


_HTML_META_TAG_RE = re.compile(r"<meta\b[^>]{1,600}>", re.IGNORECASE)
_HTML_ATTR_RE = re.compile(
    r'([A-Za-z_:\-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))',
    re.IGNORECASE,
)
_HTML_TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_CHALLENGE_OR_PAYWALL_RE = re.compile(
    r"\b(?:just\s+a\s+moment|attention\s+required|verify\s+you\s+are\s+human|"
    r"checking\s+your\s+browser|access\s+denied|403\s+forbidden|bot\s+verification|"
    r"captcha|cf-browser-verification|please\s+enable\s+cookies|subscribe\s+to\s+read|"
    r"sign\s+in\s+to\s+access|purchase\s+access)\b",
    re.IGNORECASE,
)


def _extract_handle_target_url(handle_payload: dict[str, Any]) -> str:
    """Extrae la URL destino (preferentemente HTTPS) desde una respuesta Handle System `responseCode == 1`."""
    candidates: list[str] = []
    for item in handle_payload.get("values") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("type", "")).upper() != "URL":
            continue
        data_obj = item.get("data")
        val = ""
        if isinstance(data_obj, dict):
            val = str(data_obj.get("value") or "").strip()
        elif isinstance(data_obj, str):
            val = data_obj.strip()
        if val.lower().startswith(("https://", "http://")):
            candidates.append(val)
    for url in candidates:
        if url.lower().startswith("https://"):
            return url
    return candidates[0] if candidates else ""


def _extract_html_metadata(html_text: str) -> tuple[str, str, int | None]:
    """Extrae deterministamente (title, first_author_surname, year) desde meta tags HTML o <title>."""
    metas: dict[str, list[str]] = {}
    for m in _HTML_META_TAG_RE.finditer(html_text[:250_000]):
        attrs: dict[str, str] = {}
        for am in _HTML_ATTR_RE.finditer(m.group(0)):
            k = am.group(1).lower()
            v = am.group(2) if am.group(2) is not None else (am.group(3) if am.group(3) is not None else (am.group(4) or ""))
            attrs[k] = html.unescape(v).strip()
        key = (attrs.get("name") or attrs.get("property") or "").lower().strip()
        content = attrs.get("content", "").strip()
        if key and content:
            metas.setdefault(key, []).append(content)

    title = ""
    for key in ("citation_title", "dc.title", "dcterms.title", "og:title"):
        vals = metas.get(key)
        if vals and vals[0]:
            title = re.sub(r"\s+", " ", vals[0]).strip()
            break
    if not title:
        m_title = _HTML_TITLE_RE.search(html_text[:250_000])
        if m_title:
            title = re.sub(r"\s+", " ", html.unescape(m_title.group(1))).strip()

    first_author = ""
    for key in ("citation_author", "dc.creator", "author"):
        vals = metas.get(key)
        if vals and vals[0]:
            raw_a = vals[0].strip()
            if "," in raw_a:
                first_author = raw_a.split(",", 1)[0].strip()
            else:
                parts = raw_a.split()
                first_author = parts[-1] if parts else ""
            if first_author:
                break

    year: int | None = None
    for key in ("citation_publication_date", "citation_date", "dc.date", "article:published_time"):
        vals = metas.get(key)
        if vals and vals[0]:
            ym = _YEAR_RE.search(vals[0])
            if ym:
                year = int(ym.group(1))
                break

    return title, first_author, year


def _is_blocked_or_challenge_html(status_code: int, html_text: str, extracted_title: str) -> bool:
    if status_code in (401, 402, 403, 429, 451):
        return True
    probe = f"{extracted_title}\n{html_text[:8000]}"
    return bool(_CHALLENGE_OR_PAYWALL_RE.search(probe))


def _resolve_via_handle_system(
    doi: str,
    encoded: str,
    http_client: SafeHttpClient,
    *,
    max_html_bytes: int = 2_000_000,
) -> tuple[str, dict[str, Any] | None]:
    """Fallback mundial vía Handle System (`doi.org/api/handles/<doi>`) + CSL-JSON + HTML seguro.

    Retorna:
      - `("NOT_FOUND", ...)` SOLO cuando `responseCode == 100` (Handle Not Found a nivel mundial).
      - `("FOUND", meta)` cuando `responseCode == 1` y se pudo extraer título vía CSL-JSON o HTML destino.
      - `("HANDLE_VALID_UNVERIFIED_TITLE", meta)` cuando `responseCode == 1` pero el destino bloquea (403/CAPTCHA/paywall) o no expone título.
      - `("ERROR", None)` cuando el Handle System falla por red/5xx/respuesta no concluyente.
    """
    try:
        r_hdl = http_client.get(f"https://doi.org/api/handles/{encoded}", tier=1)
    except (SecurityError, Exception):
        return "ERROR", None

    if r_hdl.status_code not in (200, 404):
        return "ERROR", None

    try:
        payload = json.loads(r_hdl.body.decode("utf-8", errors="replace"))
    except Exception:
        return "ERROR", None
    if not isinstance(payload, dict):
        return "ERROR", None

    resp_code = payload.get("responseCode")
    if resp_code == 100:
        return "NOT_FOUND", {"handle_response_code": 100}
    if resp_code != 1:
        return "ERROR", None

    target_url = _extract_handle_target_url(payload)

    # 2a. Intentar content negotiation oficial CSL-JSON en https://doi.org/<doi>
    try:
        r_csl = http_client.get(
            f"https://doi.org/{encoded}",
            tier=2,
            extra_headers={"Accept": "application/vnd.citationstyles.csl+json"},
            max_bytes=max_html_bytes,
        )
        if r_csl.status_code == 200 and r_csl.body:
            csl = json.loads(r_csl.body.decode("utf-8", errors="replace"))
            if isinstance(csl, dict):
                csl_title = str(csl.get("title") or "").strip()
                if csl_title:
                    authors = csl.get("author") or []
                    first_fam = ""
                    if isinstance(authors, list) and authors and isinstance(authors[0], dict):
                        first_fam = str(authors[0].get("family") or authors[0].get("literal") or "").strip()
                    csl_year = _extract_crossref_year(csl)
                    return "FOUND", {
                        "source": "DOI Content Negotiation (CSL-JSON)",
                        "doi": str(csl.get("DOI") or doi),
                        "title": csl_title,
                        "first_author": first_fam,
                        "year": csl_year,
                        "retraction_info": None,
                        "handle_url": target_url,
                    }
    except (SecurityError, Exception):
        pass

    # 2b. GET seguro (nivel 2, max_bytes, timeout, sin evadir paywalls/CAPTCHAs) a la URL destino del Handle
    if target_url and target_url.lower().startswith("https://"):
        try:
            r_page = http_client.get(
                target_url,
                tier=2,
                extra_headers={"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"},
                max_bytes=max_html_bytes,
            )
            if r_page.status_code in (401, 402, 403, 429, 451):
                return "HANDLE_VALID_UNVERIFIED_TITLE", {
                    "source": "Handle System (doi.org)",
                    "doi": doi,
                    "handle_url": target_url,
                    "reason": f"HTTP {r_page.status_code} en página destino",
                }
            if r_page.status_code == 200 and r_page.body:
                html_text = r_page.body[:500_000].decode("utf-8", errors="replace")
                html_title, html_author, html_year = _extract_html_metadata(html_text)
                if _is_blocked_or_challenge_html(r_page.status_code, html_text, html_title):
                    return "HANDLE_VALID_UNVERIFIED_TITLE", {
                        "source": "Handle System (doi.org)",
                        "doi": doi,
                        "handle_url": target_url,
                        "reason": "Página destino protegida por CAPTCHA, paywall o bloqueo anti-bot",
                    }
                if html_title:
                    return "FOUND", {
                        "source": "Handle System + HTML metadata",
                        "doi": doi,
                        "title": html_title,
                        "first_author": html_author,
                        "year": html_year,
                        "retraction_info": None,
                        "handle_url": target_url,
                    }
        except (SecurityError, Exception) as exc:
            return "HANDLE_VALID_UNVERIFIED_TITLE", {
                "source": "Handle System (doi.org)",
                "doi": doi,
                "handle_url": target_url,
                "reason": f"Acceso restringido o no verificable automáticamente ({type(exc).__name__})",
            }

    return "HANDLE_VALID_UNVERIFIED_TITLE", {
        "source": "Handle System (doi.org)",
        "doi": doi,
        "handle_url": target_url,
        "reason": "El Handle System confirma el DOI pero no se obtuvo título legible en la página destino",
    }


_DOI_PREFIX_NORM_RE = re.compile(r"^(?:https?://(?:dx\.)?doi\.org/|doi:\s*)", re.IGNORECASE)

_SYNTHESIS_OR_GUIDELINE_RE = re.compile(
    r"\b(?:"
    r"systematic\s+review|"
    r"meta[\-\s]?analysis|"
    r"meta[\-\s]?an[aá]lisis|"
    r"revisi[oó]n\s+sistem[aá]tica|"
    r"clinical\s+guideline|"
    r"practice\s+guideline|"
    r"gu[ií]a\s+cl[ií]nica|"
    r"gu[ií]a\s+de\s+pr[aá]ctica\s+cl[ií]nica|"
    r"umbrella\s+review|"
    r"scoping\s+review"
    r")\b",
    re.IGNORECASE,
)


def _normalize_secondary_doi(raw: Any) -> str:
    """Normaliza un DOI secundario de Crossref a minúsculas sin prefijos URL ni puntuación sobrante."""
    val = str(raw or "").strip()
    if not val:
        return ""
    val = _DOI_PREFIX_NORM_RE.sub("", val).strip()
    val = clean_doi(val).lower()
    if not val.startswith("10.") or "/" not in val:
        return ""
    return val


def _extract_crossref_date(msg: dict[str, Any]) -> str:
    """Extrae fecha ISO YYYY-MM-DD de publicación desde un objeto message de Crossref."""
    for key in ("published-print", "published-online", "issued", "created"):
        iso = _format_date_parts(msg.get(key))
        if iso:
            return iso
    return ""


def _extract_crossref_secondary_dois(
    msg: dict[str, Any],
    *,
    b_doi: str = "",
    max_refs: int = 200,
) -> list[str]:
    """Extrae hasta `max_refs` DOIs secundarios normalizados desde `message.reference[].DOI` (orden determinista)."""
    raw_refs = msg.get("reference")
    if not isinstance(raw_refs, list) or max_refs <= 0:
        return []
    b_norm = _normalize_secondary_doi(b_doi)
    collected: set[str] = set()
    for item in raw_refs:
        if len(collected) >= max_refs:
            break
        if not isinstance(item, dict):
            continue
        sec = _normalize_secondary_doi(item.get("DOI") or item.get("doi"))
        if not sec or sec == b_norm:
            continue
        collected.add(sec)
    return sorted(collected)


def _extract_crossref_updates(msg: dict[str, Any]) -> list[dict[str, str]]:
    """Extrae avisos de actualización/corrección/retractación registrados sobre B en Crossref."""
    updates: list[dict[str, str]] = []
    for field in ("updated-by", "update-by", "update-to"):
        items = msg.get(field)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            kind = f"{item.get('type', '')} {item.get('label', '')}".strip().lower()
            dt = _format_date_parts(item.get("updated"))
            if not dt and isinstance(item.get("date"), str):
                dt = item["date"].strip()
            updates.append(
                {
                    "field": field,
                    "kind": kind,
                    "date": dt,
                    "doi": str(item.get("DOI") or "").strip(),
                }
            )

    rel = msg.get("relation")
    if isinstance(rel, dict):
        for rel_key in ("is-corrected-by", "is-updated-by", "is-retracted-by", "has-expression-of-concern"):
            rel_items = rel.get(rel_key)
            if isinstance(rel_items, list) and rel_items:
                for item in rel_items:
                    notice_id = str(item.get("id", "")) if isinstance(item, dict) else ""
                    updates.append(
                        {
                            "field": f"relation.{rel_key}",
                            "kind": rel_key,
                            "date": "",
                            "doi": notice_id,
                        }
                    )
    return updates


def _parse_iso_date_safe(raw: str, *, fallback_year: int | None = None) -> date | None:
    """Convierte YYYY-MM-DD / YYYY-MM / YYYY (o fallback_year) en datetime.date determinista."""
    text = (raw or "").strip()
    if text:
        head = text.split("T", 1)[0].split(" ", 1)[0].strip()
        m_full = re.match(r"^(\d{4})-(\d{1,2})-(\d{1,2})$", head)
        if m_full:
            try:
                return date(int(m_full.group(1)), int(m_full.group(2)), int(m_full.group(3)))
            except ValueError:
                pass
        m_ym = re.match(r"^(\d{4})-(\d{1,2})$", head)
        if m_ym:
            try:
                return date(int(m_ym.group(1)), int(m_ym.group(2)), 1)
            except ValueError:
                pass
        m_y = re.match(r"^(\d{4})$", head)
        if m_y:
            try:
                return date(int(m_y.group(1)), 1, 1)
            except ValueError:
                pass
    if fallback_year and 1800 <= fallback_year <= 2100:
        return date(fallback_year, 1, 1)
    return None


def _is_synthesis_or_guideline_title(title: str) -> bool:
    """Detecta si el título de B corresponde a evidencia sintetizada o guía clínica de alto impacto."""
    if not title:
        return False
    return bool(_SYNTHESIS_OR_GUIDELINE_RE.search(title))


def _has_post_retraction_correction_or_notice(
    b_doi: str,
    b_updates: list[dict[str, str]],
    r_ret_date: date,
    rw_all_by_doi: dict[str, dict[str, Any]],
) -> bool:
    """Determina si B registra corrección/errata/retractación/EoC posterior a la retractación de R."""
    b_rw = rw_all_by_doi.get(b_doi)
    if b_rw is not None:
        b_status = str(b_rw.get("status", "")).upper()
        notices = b_rw.get("notices") or []
        if isinstance(notices, list) and notices:
            for notice in notices:
                if not isinstance(notice, dict):
                    continue
                nature = str(notice.get("nature") or "").lower()
                if any(tok in nature for tok in ("correction", "errat", "corrigend", "retract", "expression of concern")):
                    ndt = _parse_iso_date_safe(str(notice.get("date") or ""))
                    if ndt is not None and ndt >= r_ret_date:
                        return True
        if b_status in ("CORRECTION", "RETRACTED", "EXPRESSION_OF_CONCERN"):
            b_dt = _parse_iso_date_safe(str(b_rw.get("date") or b_rw.get("retraction_date") or ""))
            if b_dt is not None and b_dt >= r_ret_date:
                return True

    for upd in b_updates:
        kind = str(upd.get("kind") or "").lower()
        if any(tok in kind for tok in ("correction", "errat", "corrigend", "update", "retract", "concern", "withdraw")):
            udt = _parse_iso_date_safe(str(upd.get("date") or ""))
            if udt is not None and udt >= r_ret_date:
                return True
            if udt is None and str(upd.get("field") or "").startswith("relation."):
                return True

    return False


def _classify_zombie_lineage_status(
    *,
    b_doi: str,
    b_pub_date: date | None,
    b_updates: list[dict[str, str]],
    r_ret_date: date | None,
    rw_all_by_doi: dict[str, dict[str, Any]],
    ref_date: date,
) -> tuple[str, float | None]:
    """Clasifica la relación temporal B -> R y calcula años sin corrección registrada si aplica."""
    if b_pub_date is None or r_ret_date is None:
        return "FECHA_INDETERMINADA", None
    if b_pub_date > r_ret_date:
        return "POST_RETRACTACION_EN_B", None
    if _has_post_retraction_correction_or_notice(b_doi, b_updates, r_ret_date, rw_all_by_doi):
        return "PRE_RETRACTACION_CON_CORRECCION_EN_B", None
    years_uncorrected = round(max(0.0, (ref_date - r_ret_date).days / 365.25), 1)
    return "PRE_RETRACTACION_SIN_CORRECCION_EN_B", years_uncorrected


def _resolve_doi_online(
    doi: str,
    http_client: SafeHttpClient,
    *,
    max_secondary_refs: int = 200,
) -> tuple[str, dict[str, Any] | None]:
    """Cascada REF-01a: Crossref -> OpenAlex -> DataCite -> Handle System global (doi.org).

    Retorna (status, normalized_metadata) donde status in
    {'FOUND', 'HANDLE_VALID_UNVERIFIED_TITLE', 'NOT_FOUND', 'ERROR'}.
    """
    encoded = quote(doi, safe="/();:_-.")
    had_network_error = False

    # 1. Crossref
    try:
        r_cr = http_client.get(f"https://api.crossref.org/works/{encoded}", tier=1)
        if r_cr.status_code == 200:
            msg = json.loads(r_cr.body.decode("utf-8")).get("message", {})
            titles = msg.get("title") or []
            authors = msg.get("author") or []
            first_fam = str(authors[0].get("family", "")) if authors and isinstance(authors[0], dict) else ""
            year = _extract_crossref_year(msg)
            published_date = _extract_crossref_date(msg)
            ret_info = extract_crossref_retraction_info(msg, fallback_doi=doi)
            resolved_doi = str(msg.get("DOI", doi))
            secondary_dois = _extract_crossref_secondary_dois(
                msg,
                b_doi=resolved_doi,
                max_refs=max_secondary_refs,
            )
            crossref_updates = _extract_crossref_updates(msg)
            return "FOUND", {
                "source": "Crossref",
                "doi": resolved_doi,
                "title": str(titles[0]) if titles else "",
                "first_author": first_fam,
                "year": year,
                "published_date": published_date,
                "retraction_info": ret_info,
                "secondary_dois": secondary_dois,
                "crossref_updates": crossref_updates,
            }
        if r_cr.status_code not in (404,):
            had_network_error = True
    except (SecurityError, Exception):
        had_network_error = True

    # 2. OpenAlex
    try:
        r_oa = http_client.get(f"https://api.openalex.org/works/https://doi.org/{encoded}", tier=1)
        if r_oa.status_code == 200:
            data = json.loads(r_oa.body.decode("utf-8"))
            authorships = data.get("authorships") or []
            first_name = ""
            if authorships and isinstance(authorships[0], dict):
                first_name = str((authorships[0].get("author") or {}).get("display_name", ""))
            first_fam = first_name.split()[-1] if first_name.split() else ""
            oa_doi = str(data.get("doi", doi)).replace("https://doi.org/", "")
            oa_title = str(data.get("title") or "")
            oa_ret = (
                {
                    "doi": oa_doi,
                    "title": oa_title,
                    "retraction_date": "",
                    "reason": "OpenAlex is_retracted=true",
                    "source": "OpenAlex",
                }
                if data.get("is_retracted") is True
                else None
            )
            return "FOUND", {
                "source": "OpenAlex",
                "doi": oa_doi,
                "title": oa_title,
                "first_author": first_fam,
                "year": data.get("publication_year"),
                "published_date": str(data.get("publication_date") or ""),
                "retraction_info": oa_ret,
                "secondary_dois": [],
                "crossref_updates": [],
            }
        if r_oa.status_code not in (404,):
            had_network_error = True
    except (SecurityError, Exception):
        had_network_error = True

    # 3. DataCite (datasets/repositorios)
    try:
        r_dc = http_client.get(f"https://api.datacite.org/dois/{encoded}", tier=1)
        if r_dc.status_code == 200:
            attrs = json.loads(r_dc.body.decode("utf-8")).get("data", {}).get("attributes", {})
            titles = attrs.get("titles") or []
            creators = attrs.get("creators") or []
            first_fam = ""
            if creators and isinstance(creators[0], dict):
                first_fam = str(creators[0].get("familyName") or creators[0].get("name") or "").split(",")[0].split()[-1]
            return "FOUND", {
                "source": "DataCite",
                "doi": str(attrs.get("doi", doi)),
                "title": str(titles[0].get("title", "")) if titles and isinstance(titles[0], dict) else "",
                "first_author": first_fam,
                "year": attrs.get("publicationYear"),
                "published_date": "",
                "retraction_info": None,
                "secondary_dois": [],
                "crossref_updates": [],
            }
        if r_dc.status_code not in (404,):
            had_network_error = True
    except (SecurityError, Exception):
        had_network_error = True

    if had_network_error:
        return "ERROR", None

    # 4. Fallback mundial en Handle System (agencias regionales CNKI/JaLC/KISTI/mEDRA/Airiti, etc.)
    return _resolve_via_handle_system(doi, encoded, http_client)


def _extract_crossref_year(msg: dict[str, Any]) -> int | None:
    for key in ("published-print", "published-online", "issued", "created"):
        parts = (msg.get(key) or {}).get("date-parts") or []
        if parts and parts[0]:
            try:
                return int(parts[0][0])
            except (TypeError, ValueError):
                pass
    return None


def _reverse_search_online(
    ref: ParsedReference,
    http_client: SafeHttpClient,
) -> tuple[str, dict[str, Any] | None]:
    """Búsqueda inversa por título + primer autor + año en Crossref y OpenAlex."""
    query = " ".join(p for p in (ref.title, ref.first_author_surname, str(ref.year or "")) if p).strip()
    if not query:
        return "NOT_FOUND", None
    encoded_q = quote(query)
    had_error = False

    # Crossref query
    try:
        r_cr = http_client.get(f"https://api.crossref.org/works?query.bibliographic={encoded_q}&rows=3", tier=1)
        if r_cr.status_code == 200:
            items = json.loads(r_cr.body.decode("utf-8")).get("message", {}).get("items", [])
            for msg in items:
                titles = msg.get("title") or []
                cand_title = str(titles[0]) if titles else ""
                if cand_title and _title_similarity(ref.title, cand_title) >= 0.75:
                    authors = msg.get("author") or []
                    first_fam = str(authors[0].get("family", "")) if authors and isinstance(authors[0], dict) else ""
                    return "FOUND", {
                        "source": "Crossref",
                        "doi": str(msg.get("DOI", "")),
                        "title": cand_title,
                        "first_author": first_fam,
                        "year": _extract_crossref_year(msg),
                    }
        elif r_cr.status_code not in (404,):
            had_error = True
    except (SecurityError, Exception):
        had_error = True

    # OpenAlex search
    try:
        r_oa = http_client.get(f"https://api.openalex.org/works?search={encoded_q}&per-page=3", tier=1)
        if r_oa.status_code == 200:
            results = json.loads(r_oa.body.decode("utf-8")).get("results", [])
            for item in results:
                cand_title = str(item.get("title") or "")
                if cand_title and _title_similarity(ref.title, cand_title) >= 0.75:
                    authorships = item.get("authorships") or []
                    first_name = ""
                    if authorships and isinstance(authorships[0], dict):
                        first_name = str((authorships[0].get("author") or {}).get("display_name", ""))
                    first_fam = first_name.split()[-1] if first_name.split() else ""
                    return "FOUND", {
                        "source": "OpenAlex",
                        "doi": str(item.get("doi", "")).replace("https://doi.org/", ""),
                        "title": cand_title,
                        "first_author": first_fam,
                        "year": item.get("publication_year"),
                    }
        elif r_oa.status_code not in (404,):
            had_error = True
    except (SecurityError, Exception):
        had_error = True

    return ("ERROR", None) if had_error else ("NOT_FOUND", None)


def _title_similarity(a: str, b: str) -> float:
    na = re.sub(r"[^a-z0-9\s]", "", strip_diacritics(a).lower()).strip()
    nb = re.sub(r"[^a-z0-9\s]", "", strip_diacritics(b).lower()).strip()
    if not na or not nb:
        return 0.0
    return SequenceMatcher(None, na, nb).ratio()


def run_reference_checks(
    *,
    pkg: LoadedPackage,
    anonymized_text: str,
    anonymized_sections: dict[str, str],
    identity_lane: IsolatedIdentityLane,
    config: dict[str, Any],
    http_client: SafeHttpClient,
    rw_index_path: Path | None = None,
    trace_zombie_lineage: bool = False,
    fixed_timestamp: str | None = None,
) -> tuple[list[Finding], list[str], list[str], list[str], list[RuleNotVerified]]:
    """Ejecuta REF-01a/b, REF-02a/b, REF-02c (opt-in) y REF-03."""
    findings: list[Finding] = []
    executed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    not_verified: list[RuleNotVerified] = []

    if pkg.is_scanned_pdf:
        for rid in ("REF-01a", "REF-01b", "REF-02a", "REF-02b", "REF-03"):
            not_verified.append(
                RuleNotVerified(rid, "PDF_SIN_CAPA_TEXTO_OCR_REQUERIDO", "Sin capa de texto extraíble.")
            )
        if trace_zombie_lineage:
            not_verified.append(
                RuleNotVerified("REF-02c", "PDF_SIN_CAPA_TEXTO_OCR_REQUERIDO", "Sin capa de texto extraíble.")
            )
        else:
            not_applicable.append("REF-02c")
        return findings, executed, passed, not_applicable, not_verified

    refs_text = anonymized_sections.get("references", "")
    refs = parse_references(refs_text, self_dois=pkg.self_dois)
    if not refs:
        not_verified.append(
            RuleNotVerified("REF-01a", "SIN_SECCION_REFERENCIAS", "No se detectaron entradas bibliográficas estructuradas.")
        )
        if trace_zombie_lineage:
            not_verified.append(
                RuleNotVerified("REF-02c", "SIN_SECCION_REFERENCIAS", "No se detectaron entradas bibliográficas estructuradas.")
            )
        else:
            not_applicable.append("REF-02c")
        return findings, executed, passed, not_applicable, not_verified

    thresholds_cfg = config.get("thresholds", {})
    ref_cfg = thresholds_cfg.get("ref_01", {})
    min_title_sim = float(ref_cfg.get("min_title_similarity", 0.75))
    max_year_diff = int(ref_cfg.get("max_year_diff", 1))
    max_typo_dist = int(ref_cfg.get("max_typo_edit_distance", 2))
    max_workers = max(1, min(8, int(ref_cfg.get("max_workers", 4))))
    max_online_seconds = float(ref_cfg.get("max_online_seconds", 90.0))

    ref02c_cfg = thresholds_cfg.get("ref_02c", {})
    max_secondary_refs_per_b = max(
        1,
        int(
            ref02c_cfg.get(
                "max_secondary_refs_per_b",
                thresholds_cfg.get("ref_02c_max_secondary_refs_per_b", 200),
            )
        ),
    )

    ref03_cfg = thresholds_cfg.get("ref_03", {})
    max_self_rate = float(ref03_cfg.get("self_citation_rate_max", 0.35))
    min_refs_self = int(ref03_cfg.get("min_references_for_self_citation", 10))

    rw_by_doi, rw_records, rw_meta = _load_retraction_snapshot(rw_index_path=rw_index_path)

    # --- PASO 0 (PRIORITARIO): Verificar self_doi del propio manuscrito ANTES del bucle de bibliografía ---
    # Evita que un HTTP 429 / circuit breaker de Crossref durante las referencias silencie REF-02a sobre el propio paper.
    self_retraction_findings: list[Finding] = []
    self_doi_unverified_reasons: list[str] = []
    if pkg.self_dois:
        for self_doi in pkg.self_dois[:2]:
            self_ret: dict[str, Any] | None = rw_by_doi.get(self_doi.lower())
            if self_ret is None and http_client.online:
                s_stat, s_meta = _resolve_doi_online(self_doi, http_client, max_secondary_refs=0)
                if s_stat == "FOUND" and s_meta and s_meta.get("retraction_info"):
                    self_ret = dict(s_meta["retraction_info"])
                elif s_stat == "ERROR":
                    if http_client.is_circuit_open("api.crossref.org"):
                        self_doi_unverified_reasons.append(f"Crossref circuit breaker abierto para DOI propio {self_doi}")
                    else:
                        self_doi_unverified_reasons.append(f"Fallo temporal/HTTP 429 consultando DOI propio {self_doi}")
                elif s_stat == "NOT_FOUND" and http_client.is_circuit_open("api.crossref.org"):
                    self_doi_unverified_reasons.append(f"Crossref circuit breaker abierto (solo fallback sin metadatos de retractación) para {self_doi}")
            if self_ret is not None:
                ret_dt = str(self_ret.get("retraction_date", ""))
                ret_rsn = str(self_ret.get("reason", "Retracted"))
                self_retraction_findings.append(
                    make_finding(
                        rule_id="REF-02a",
                        family=FamilyCode.REF.value,
                        layer="Capas 3-4",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                        location=f"{pkg.manuscript_name} (DOI propio: {self_doi})",
                        evidence=(
                            f"El propio manuscrito auditado (DOI: {self_doi}) figura formalmente RETRACTADO "
                            f"en registro externo ({ret_rsn}"
                            f"{f', fecha: {ret_dt}' if ret_dt else ''})."
                        ),
                        normalized_target=f"self_retracted:{self_doi.lower()}",
                        evidence_fingerprint=f"self_retracted:{self_doi.lower()}",
                        retraction_taxonomy=ret_rsn,
                    )
                )

    # --- REF-01a y REF-01b (con concurrencia acotada 100 % determinista) ---
    executed.extend(["REF-01a", "REF-01b"])
    ref01a_issue = False
    ref01b_issue = False
    doi_lookup_errors = 0
    doi_budget_skipped = 0
    reverse_search_errors = 0
    reverse_search_circuit_skipped = 0
    online_retractions_by_doi: dict[str, dict[str, Any]] = {}

    # Pre-validación offline determinista + recolección de tareas remotas
    isbn_validity: dict[int, tuple[bool, str]] = {}
    doi_syntax_ok: dict[int, bool] = {}
    for pos, ref in enumerate(refs):
        if ref.isbn:
            isbn_validity[pos] = validate_isbn(ref.isbn)
        if ref.doi:
            doi_syntax_ok[pos] = validate_doi_syntax(ref.doi)

    # Ejecución remota acotada (max_workers=4, caché de sesión thread-safe en http_client)
    # Todos los resultados se indexan por `pos` y se ensamblan secuencialmente al final -> orden 100 % determinista.
    online_results: dict[int, dict[str, Any]] = {}
    if http_client.online:
        t_online_start = time.monotonic()
        enforce_budget = http_client.transport is None and max_online_seconds > 0

        def _budget_exhausted() -> bool:
            return enforce_budget and (time.monotonic() - t_online_start) >= max_online_seconds

        def _fetch_for_ref(pos: int, ref: ParsedReference) -> tuple[int, dict[str, Any]]:
            out: dict[str, Any] = {}
            if _budget_exhausted():
                out["budget_exceeded"] = True
                return pos, out

            # 1. ISBN online (OpenLibrary)
            if ref.isbn and not ref.doi and isbn_validity.get(pos, (False, ""))[0]:
                clean_isbn = re.sub(r"[^0-9Xx]", "", ref.isbn).upper()
                try:
                    r_ol = http_client.get(f"https://openlibrary.org/isbn/{clean_isbn}.json", tier=1)
                    out["isbn_status"] = r_ol.status_code
                    out["clean_isbn"] = clean_isbn
                    if r_ol.status_code == 200:
                        out["isbn_body"] = r_ol.body.decode("utf-8", errors="replace")
                except (CircuitOpenError, SecurityError, Exception) as exc:
                    out["isbn_error"] = str(exc)
                    out["clean_isbn"] = clean_isbn

            # 2. DOI online (Crossref -> OpenAlex -> DataCite -> Handle System)
            if ref.doi and doi_syntax_ok.get(pos, False):
                if _budget_exhausted():
                    out["budget_exceeded"] = True
                    return pos, out
                status, meta = _resolve_doi_online(
                    ref.doi,
                    http_client,
                    max_secondary_refs=(max_secondary_refs_per_b if trace_zombie_lineage else 0),
                )
                out["doi_status"] = status
                out["doi_meta"] = meta
                if status == "NOT_FOUND" and not _budget_exhausted():
                    rev_st, rev_meta = _reverse_search_online(ref, http_client)
                    out["doi_rev_status"] = rev_st
                    out["doi_rev_meta"] = rev_meta
            elif not ref.doi and not ref.isbn:
                if http_client.is_circuit_open("api.crossref.org") and http_client.is_circuit_open("api.openalex.org"):
                    out["rev_circuit_skipped"] = True
                elif _budget_exhausted():
                    out["budget_exceeded"] = True
                else:
                    rev_st, rev_meta = _reverse_search_online(ref, http_client)
                    out["rev_status"] = rev_st
                    out["rev_meta"] = rev_meta
            return pos, out

        # Priorizar referencias con DOI/ISBN antes que búsquedas inversas sin DOI para maximizar cobertura dentro del presupuesto
        prioritized_positions = [
            p for p, r in enumerate(refs) if (r.doi and doi_syntax_ok.get(p, False)) or (r.isbn and not r.doi and isbn_validity.get(p, (False, ""))[0])
        ] + [
            p for p, r in enumerate(refs) if not r.doi and not r.isbn
        ]

        if prioritized_positions:
            worker_count = min(max_workers, len(prioritized_positions))
            if worker_count <= 1:
                for p in prioritized_positions:
                    rp, rdata = _fetch_for_ref(p, refs[p])
                    online_results[rp] = rdata
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as executor:
                    futures = [executor.submit(_fetch_for_ref, p, refs[p]) for p in prioritized_positions]
                    for fut in concurrent.futures.as_completed(futures):
                        rp, rdata = fut.result()
                        online_results[rp] = rdata

    # Ensamblaje ESTRICTAMENTE secuencial por orden determinista de `refs`
    for pos, ref in enumerate(refs):
        res_data = online_results.get(pos, {})

        # 1. Validación de ISBN
        if ref.isbn:
            is_valid_isbn, isbn_type = isbn_validity[pos]
            if not is_valid_isbn:
                ref01a_issue = True
                findings.append(
                    make_finding(
                        rule_id="REF-01a",
                        family=FamilyCode.REF.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                        location=f"Referencia #{ref.index}",
                        evidence=f"ISBN '{ref.isbn}' falla validación de dígito verificador ({isbn_type}).",
                        normalized_target=f"ref:{ref.index}:isbn:{ref.isbn}",
                        evidence_fingerprint=f"invalid_isbn:{ref.isbn}",
                    )
                )
            elif http_client.online and not ref.doi:
                if res_data.get("budget_exceeded"):
                    doi_budget_skipped += 1
                elif "isbn_error" in res_data:
                    not_verified.append(
                        RuleNotVerified(
                            "REF-01a-online",
                            "OPENLIBRARY_ERROR",
                            f"Error consultando ISBN {res_data.get('clean_isbn', '')}: {res_data['isbn_error']}",
                        )
                    )
                elif res_data.get("isbn_status") == 404:
                    clean_isbn = str(res_data.get("clean_isbn", ""))
                    ref01a_issue = True
                    findings.append(
                        make_finding(
                            rule_id="REF-01a",
                            family=FamilyCode.REF.value,
                            layer="Capas 3-4",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.ADVERTENCIA.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"Referencia #{ref.index}",
                            evidence=f"Libro con ISBN válido '{clean_isbn}' no encontrado en OpenLibrary (HTTP 404).",
                            normalized_target=f"ref:{ref.index}:isbn_404:{clean_isbn}",
                            evidence_fingerprint=f"isbn_404:{clean_isbn}",
                        )
                    )
                elif res_data.get("isbn_status") == 200 and "isbn_body" in res_data:
                    clean_isbn = str(res_data.get("clean_isbn", ""))
                    book_data = json.loads(res_data["isbn_body"])
                    resolved_title = str(book_data.get("title", ""))
                    if resolved_title and ref.title and _title_similarity(ref.title, resolved_title) < min_title_sim:
                        ref01b_issue = True
                        findings.append(
                            make_finding(
                                rule_id="REF-01b",
                                family=FamilyCode.REF.value,
                                layer="Capas 3-4",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.CRITICO.value,
                                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                location=f"Referencia #{ref.index} (ISBN {clean_isbn})",
                                evidence=f"ISBN {clean_isbn} corresponde al libro '{resolved_title}', que no coincide con la cita '{ref.title}'.",
                                normalized_target=f"ref:isbn_mismatch:{clean_isbn}",
                                evidence_fingerprint=f"{resolved_title}|{ref.title}",
                            )
                        )

        # 2. Validación de DOI
        if ref.doi:
            if not doi_syntax_ok[pos]:
                ref01a_issue = True
                findings.append(
                    make_finding(
                        rule_id="REF-01a",
                        family=FamilyCode.REF.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                        location=f"Referencia #{ref.index}",
                        evidence=f"DOI sintácticamente malformado: '{ref.doi}'.",
                        normalized_target=f"ref:{ref.index}:bad_doi",
                        evidence_fingerprint=ref.doi,
                    )
                )
            elif http_client.online:
                if res_data.get("budget_exceeded"):
                    doi_budget_skipped += 1
                    continue
                status = res_data.get("doi_status", "ERROR")
                meta = res_data.get("doi_meta")
                if status == "ERROR":
                    doi_lookup_errors += 1
                    not_verified.append(
                        RuleNotVerified("REF-01a-online", "API_EXTERNA_NO_DISPONIBLE", f"No se pudo verificar DOI {ref.doi} por fallo temporal de red/API.")
                    )
                elif status == "NOT_FOUND":
                    rev_status = res_data.get("doi_rev_status", "NOT_FOUND")
                    rev_meta = res_data.get("doi_rev_meta")
                    is_minor_typo = (
                        rev_status == "FOUND"
                        and rev_meta is not None
                        and bool(rev_meta.get("doi"))
                        and levenshtein_distance(ref.doi.lower(), str(rev_meta["doi"]).lower()) <= max_typo_dist
                    )
                    ref01a_issue = True
                    if is_minor_typo and rev_meta is not None:
                        findings.append(
                            make_finding(
                                rule_id="REF-01a",
                                family=FamilyCode.REF.value,
                                layer="Capas 3-4",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.ADVERTENCIA.value,
                                pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                                location=f"Referencia #{ref.index} (DOI: {ref.doi})",
                                evidence=(
                                    f"DOI '{ref.doi}' devolvió 404, pero existe coincidencia de metadatos con DOI cercano "
                                    f"'{rev_meta['doi']}' (distancia Levenshtein <= {max_typo_dist})."
                                ),
                                normalized_target=f"doi_typo:{ref.doi}",
                                evidence_fingerprint=f"{ref.doi}->{rev_meta['doi']}",
                            )
                        )
                    else:
                        findings.append(
                            make_finding(
                                rule_id="REF-01a",
                                family=FamilyCode.REF.value,
                                layer="Capas 3-4",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.CRITICO.value,
                                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                location=f"Referencia #{ref.index} (DOI: {ref.doi})",
                                evidence=(
                                    f"DOI inexistente a nivel mundial: '{ref.doi}' devolvió HTTP 404 en Crossref, OpenAlex y DataCite, "
                                    "y responseCode=100 (Handle Not Found) en el Handle System (doi.org)."
                                ),
                                normalized_target=f"doi_missing:{ref.doi}",
                                evidence_fingerprint=f"404_all:{ref.doi}",
                            )
                        )
                elif status == "HANDLE_VALID_UNVERIFIED_TITLE" and meta is not None:
                    reason_detail = str(meta.get("reason") or "acceso restringido en página destino")
                    target_url = str(meta.get("handle_url") or "")
                    findings.append(
                        make_finding(
                            rule_id="REF-01b",
                            family=FamilyCode.REF.value,
                            layer="Capas 3-4",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.INFORMATIVO.value,
                            pattern_class=PatternClass.NEUTRO_INFORMATIVO.value,
                            location=f"Referencia #{ref.index} (DOI: {ref.doi})",
                            evidence=(
                                f"DOI '{ref.doi}' es válido en el Handle System global (responseCode=1"
                                f"{f', URL: {target_url}' if target_url else ''}), pero su título requiere verificación manual "
                                f"({reason_detail})."
                            ),
                            normalized_target=f"doi_handle_valid_manual_title:{ref.doi}",
                            evidence_fingerprint=f"handle_valid_unverified:{ref.doi}",
                            human_review_required=True,
                        )
                    )
                elif status == "FOUND" and meta is not None:
                    if meta.get("retraction_info"):
                        online_retractions_by_doi[ref.doi.lower()] = dict(meta["retraction_info"])
                    # REF-01b: Coherencia de metadatos DOI vs cita (limpiando etiquetas HTML <i>/<sub> de Crossref)
                    meta_title_str = re.sub(r"<[^>]+>", " ", str(meta.get("title", "")))
                    meta_title_str = re.sub(r"\s+", " ", meta_title_str).strip()
                    title_sim = _title_similarity(ref.title, meta_title_str) if ref.title and meta_title_str else 1.0
                    if meta_title_str and title_sim < min_title_sim:
                        norm_raw = re.sub(r"[^a-z0-9\s]", " ", strip_diacritics(ref.raw).lower())
                        norm_raw = re.sub(r"\s+", " ", norm_raw).strip()
                        norm_mt = re.sub(r"[^a-z0-9\s]", " ", strip_diacritics(meta_title_str).lower())
                        norm_mt = re.sub(r"\s+", " ", norm_mt).strip()
                        if norm_mt and norm_mt in norm_raw:
                            title_sim = 1.0
                        else:
                            mt_tokens = [t for t in norm_mt.split() if len(t) >= 3]
                            raw_token_set = set(norm_raw.split())
                            if mt_tokens:
                                overlap = sum(1 for t in mt_tokens if t in raw_token_set) / len(mt_tokens)
                                if overlap > title_sim:
                                    title_sim = overlap

                    meta_year = meta.get("year")
                    year_diff = abs(ref.year - int(meta_year)) if (ref.year and meta_year) else 0
                    meta_author = strip_diacritics(str(meta.get("first_author", ""))).lower()
                    raw_author_head = re.sub(
                        r"[^a-z\s]",
                        " ",
                        strip_diacritics(ref.raw[:90]).lower(),
                    )
                    meta_author_tokens = [t for t in re.findall(r"[a-z]{3,}", meta_author)]
                    compound_author_match = bool(
                        meta_author_tokens and all(tok in raw_author_head.split() for tok in meta_author_tokens)
                    )
                    author_mismatch = bool(
                        ref.first_author_surname
                        and meta_author
                        and not compound_author_match
                        and ref.first_author_surname != meta_author
                        and SequenceMatcher(None, ref.first_author_surname, meta_author).ratio() < 0.70
                    )

                    if title_sim < min_title_sim and (author_mismatch or year_diff > max_year_diff):
                        ref01b_issue = True
                        findings.append(
                            make_finding(
                                rule_id="REF-01b",
                                family=FamilyCode.REF.value,
                                layer="Capas 3-4",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.CRITICO.value,
                                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                location=f"Referencia #{ref.index} (DOI: {ref.doi})",
                                evidence=(
                                    f"DOI '{ref.doi}' ({meta['source']}) resuelve a obra distinta: "
                                    f"título='{meta_title_str}', autor='{meta['first_author']}', año={meta_year} "
                                    f"vs. citado '{ref.title}' ({ref.first_author_surname}, {ref.year}; sim={title_sim:.2f})."
                                ),
                                normalized_target=f"doi_mismatch:{ref.doi}",
                                evidence_fingerprint=f"{ref.doi}:{meta_title_str[:40]}",
                            )
                        )
                    elif year_diff > max_year_diff or title_sim < min_title_sim:
                        ref01b_issue = True
                        findings.append(
                            make_finding(
                                rule_id="REF-01b",
                                family=FamilyCode.REF.value,
                                layer="Capas 3-4",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.ADVERTENCIA.value,
                                pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                                location=f"Referencia #{ref.index} (DOI: {ref.doi})",
                                evidence=(
                                    f"Discrepancia menor de metadatos en DOI '{ref.doi}': "
                                    f"resuelto ({meta['first_author']}, {meta_year}) vs. citado ({ref.first_author_surname}, {ref.year}; sim={title_sim:.2f})."
                                ),
                                normalized_target=f"doi_minor_meta:{ref.doi}",
                                evidence_fingerprint=f"{ref.doi}:{year_diff}",
                            )
                        )
        elif not ref.isbn and http_client.online:
            if res_data.get("budget_exceeded"):
                doi_budget_skipped += 1
            elif res_data.get("rev_circuit_skipped"):
                reverse_search_circuit_skipped += 1
            else:
                rev_status = res_data.get("rev_status", "ERROR")
                if rev_status == "NOT_FOUND":
                    ref01a_issue = True
                    findings.append(
                        make_finding(
                            rule_id="REF-01a",
                            family=FamilyCode.REF.value,
                            layer="Capas 3-4",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.ADVERTENCIA.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"Referencia #{ref.index}",
                            evidence=(
                                f"Referencia sin DOI/ISBN no localizada en Crossref/OpenAlex ('{ref.title[:90]}'). "
                                "Puede corresponder a literatura gris o revista regional no indexada; requiere verificación manual."
                            ),
                            normalized_target=f"ref_nodoi_unverified:{ref.index}",
                            evidence_fingerprint=ref.title[:60],
                        )
                    )
                    not_verified.append(
                        RuleNotVerified(
                            "REF-01a-reverse",
                            "FUENTE_NO_INDEXADA_SIN_DOI",
                            f"Referencia #{ref.index} carece de DOI/ISBN y no figura en Crossref/OpenAlex.",
                        )
                    )
                elif rev_status == "ERROR":
                    reverse_search_errors += 1

    if doi_budget_skipped > 0:
        not_verified.append(
            RuleNotVerified(
                "REF-01a-online",
                "PRESUPUESTO_TIEMPO_API_AGOTADO",
                f"{doi_budget_skipped} referencia(s) omitidas tras alcanzar el presupuesto de {max_online_seconds:.0f} s para consultas remotas.",
            )
        )

    if reverse_search_errors > 0 or reverse_search_circuit_skipped > 0:
        total_unverified = reverse_search_errors + reverse_search_circuit_skipped
        reason_code = "API_RATE_LIMITED_CIRCUIT_OPEN" if reverse_search_circuit_skipped > 0 else "API_EXTERNA_NO_DISPONIBLE"
        not_verified.append(
            RuleNotVerified(
                "REF-01a-reverse",
                reason_code,
                f"{total_unverified} referencia(s) sin DOI no verificadas por límite de tasa/timeout en Crossref/OpenAlex "
                f"(circuit breaker omitió {reverse_search_circuit_skipped} consulta(s) redundantes).",
            )
        )

    if not http_client.online:
        not_verified.append(
            RuleNotVerified("REF-01a-online" if ref01a_issue else "REF-01a", "MODO_OFFLINE", "Resolución remota en Crossref/OpenAlex/DataCite/OpenLibrary requiere --online.")
        )
        not_verified.append(
            RuleNotVerified("REF-01b", "MODO_OFFLINE", "Contraste remoto de metadatos de referencias requiere --online.")
        )
    else:
        if not ref01a_issue and doi_lookup_errors == 0 and doi_budget_skipped == 0 and reverse_search_errors == 0 and reverse_search_circuit_skipped == 0:
            passed.append("REF-01a")
        if not ref01b_issue and doi_lookup_errors == 0 and doi_budget_skipped == 0:
            passed.append("REF-01b")

    # --- REF-02a y REF-02b: Retraction Watch offline snapshot + retractaciones Crossref/OpenAlex online + contexto ±2 oraciones ---
    executed.extend(["REF-02a", "REF-02b"])
    body_without_refs = "\n".join(
        val for key, val in anonymized_sections.items() if key != "references"
    )
    sentences = _split_sentences(body_without_refs)
    manuscript_years = [int(y) for y in _YEAR_RE.findall(anonymized_sections.get("header", "") + " " + anonymized_sections.get("methods", ""))]
    manuscript_year = max(manuscript_years) if manuscript_years else 2026

    ref02a_hit = bool(self_retraction_findings)
    ref02b_hit = False
    findings.extend(self_retraction_findings)

    def _sentence_cites_index(sentence: str, target_idx: int) -> bool:
        for grp in re.findall(r"\[([0-9,\s–\-]+)\]", sentence):
            for part in grp.split(","):
                tok = part.strip()
                if not tok:
                    continue
                m_rng = re.match(r"^(\d+)\s*[–\-]\s*(\d+)$", tok)
                if m_rng:
                    lo_r, hi_r = int(m_rng.group(1)), int(m_rng.group(2))
                    if lo_r <= target_idx <= hi_r and (hi_r - lo_r) <= 50:
                        return True
                elif tok.isdigit() and int(tok) == target_idx:
                    return True
        return False

    for ref in refs:
        rw_match: dict[str, Any] | None = None
        if ref.doi and ref.doi.lower() in rw_by_doi:
            rw_match = rw_by_doi[ref.doi.lower()]
        elif ref.doi and ref.doi.lower() in online_retractions_by_doi:
            rw_match = online_retractions_by_doi[ref.doi.lower()]
        else:
            for rec in rw_records:
                if _title_similarity(ref.title, str(rec.get("title", ""))) >= 0.78:
                    rw_match = rec
                    break

        if rw_match is None:
            continue

        retraction_date = str(rw_match.get("retraction_date", ""))
        reason = str(rw_match.get("reason", "Unknown"))
        ret_year = int(retraction_date[:4]) if len(retraction_date) >= 4 and retraction_date[:4].isdigit() else 0
        temporal_note = (
            f"retractado el {retraction_date} (anterior al manuscrito {manuscript_year})"
            if ret_year and ret_year <= manuscript_year
            else (f"retractado el {retraction_date}" if retraction_date else "marcado como retractado en Crossref/OpenAlex")
        )

        # Buscar menciones de esta referencia en el texto principal (por [idx], rango [a-b], (Autor, Año) o apellido+año)
        mention_indices: list[int] = []
        author_year_pat = (
            re.compile(
                rf"\b{re.escape(ref.first_author_surname)}\b[^.;\n]{{0,35}}\b{ref.year}\b",
                re.IGNORECASE,
            )
            if ref.first_author_surname and ref.year
            else None
        )
        for s_idx, sent in enumerate(sentences):
            norm_sent = strip_diacritics(sent)
            if _sentence_cites_index(sent, ref.index) or (author_year_pat and author_year_pat.search(norm_sent)):
                mention_indices.append(s_idx)

        # También revisar si aparece en tablas de inclusión del manuscrito
        in_inclusion_table = False
        for tbl in pkg.manuscript_tables:
            tbl_blob = strip_diacritics(" ".join([" ".join(tbl.headers)] + [" ".join(r) for r in tbl.rows])).lower()
            if ref.first_author_surname and ref.year and (ref.first_author_surname in tbl_blob and str(ref.year) in tbl_blob):
                in_inclusion_table = True
                break

        # Ventana ±2 oraciones alrededor de cada mención
        windows: list[str] = []
        for m_idx in mention_indices:
            lo = max(0, m_idx - 2)
            hi = min(len(sentences), m_idx + 3)
            windows.append(" ".join(sentences[lo:hi]))
        combined_context = " | ".join(windows)

        has_explicit_retraction_notice = bool(_RETRACTION_CONTEXT_CRITIQUE_RE.search(combined_context))
        has_affirmative_support = bool(_AFFIRMATIVE_SUPPORT_RE.search(combined_context)) or in_inclusion_table

        if has_explicit_retraction_notice and not in_inclusion_table:
            # Caso (b): crítica explícita mencionando retractación -> INFORMATIVO / NEUTRO_INFORMATIVO
            ref02b_hit = True
            findings.append(
                make_finding(
                    rule_id="REF-02b",
                    family=FamilyCode.REF.value,
                    layer="Capas 1 y 4",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.INFORMATIVO.value,
                    pattern_class=PatternClass.NEUTRO_INFORMATIVO.value,
                    location=f"Referencia #{ref.index} (DOI: {rw_match.get('doi')})",
                    evidence=(
                        f"Artículo retractado correctamente contextualizado ({temporal_note}; motivo: {reason}). "
                        f"Contexto (±2 oraciones): '{combined_context[:220]}'."
                    ),
                    normalized_target=f"retracted_contextualized:{rw_match.get('doi')}",
                    evidence_fingerprint=f"contextualized:{rw_match.get('doi')}",
                    retraction_taxonomy=reason,
                )
            )
        elif has_affirmative_support or not mention_indices:
            # Caso (a): soporte afirmativo o inclusión en síntesis/bibliografía sin aviso -> CRITICO
            ref02a_hit = True
            findings.append(
                make_finding(
                    rule_id="REF-02a",
                    family=FamilyCode.REF.value,
                    layer="Capas 3-4",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.CRITICO.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=f"Referencia #{ref.index} (DOI: {rw_match.get('doi')})",
                    evidence=(
                        f"Cita a artículo retractado ('{rw_match.get('title') or ref.title or rw_match.get('doi')}', "
                        f"{temporal_note}; motivo: {reason}) "
                        f"utilizada sin aviso de retractación"
                        f"{' e incluida en tabla de síntesis' if in_inclusion_table else ''}."
                    ),
                    normalized_target=f"retracted_zombie:{rw_match.get('doi')}",
                    evidence_fingerprint=f"zombie:{rw_match.get('doi')}",
                    retraction_taxonomy=reason,
                )
            )
        else:
            # Caso (c): contexto ambiguo -> ADVERTENCIA (HEUR)
            ref02b_hit = True
            findings.append(
                make_finding(
                    rule_id="REF-02b",
                    family=FamilyCode.REF.value,
                    layer="Capas 1 y 4",
                    certainty=Certainty.HEUR.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=f"Referencia #{ref.index} (DOI: {rw_match.get('doi')})",
                    evidence=(
                        f"Cita a artículo retractado ({temporal_note}; motivo: {reason}) en contexto ambiguo "
                        f"(±2 oraciones): '{combined_context[:220]}'."
                    ),
                    normalized_target=f"retracted_ambiguous:{rw_match.get('doi')}",
                    evidence_fingerprint=f"ambiguous:{rw_match.get('doi')}",
                    retraction_taxonomy=reason,
                    human_review_required=True,
                )
            )

    if not ref02a_hit:
        if self_doi_unverified_reasons:
            reason_code = (
                "API_RATE_LIMITED_CIRCUIT_OPEN"
                if http_client.is_circuit_open("api.crossref.org")
                else "API_EXTERNA_NO_DISPONIBLE"
            )
            not_verified.append(
                RuleNotVerified(
                    "REF-02a",
                    reason_code,
                    "; ".join(self_doi_unverified_reasons),
                )
            )
        elif not http_client.online and not rw_meta.get("is_full_index"):
            not_verified.append(
                RuleNotVerified(
                    "REF-02a",
                    "OFFLINE_CURATED_SEED_ONLY",
                    (
                        f"Modo --offline sin coincidencias en la semilla curada local ({len(rw_records)} DOIs); "
                        "la verificación amplia de retractaciones requiere --online o un índice completo con --rw-index."
                    ),
                )
            )
        else:
            passed.append("REF-02a")
    if not ref02b_hit:
        passed.append("REF-02b")

    # --- REF-02c (opt-in): Rastreo de contaminación bibliográfica de segundo grado (Manuscrito -> B -> R) ---
    if not trace_zombie_lineage:
        not_applicable.append("REF-02c")
    elif not http_client.online:
        not_verified.append(
            RuleNotVerified(
                "REF-02c",
                "MODO_OFFLINE",
                (
                    "El rastreo de linaje bibliográfico de segundo grado (--trace-zombie-lineage) "
                    "requiere metadatos de referencias de segundo grado en línea (--online)."
                ),
            )
        )
    else:
        executed.append("REF-02c")
        ref_date = _parse_iso_date_safe((fixed_timestamp or "")[:10]) or datetime.now(timezone.utc).date()
        rw_all_by_doi: dict[str, dict[str, Any]] = rw_meta.get("all_by_doi") or {}

        # Recolectar referencias B resueltas (reutilizando message.reference[].DOI ya obtenido de Crossref: 0 peticiones extra)
        resolved_b_by_doi: dict[str, dict[str, Any]] = {}
        for pos, ref in enumerate(refs):
            res_data = online_results.get(pos, {})
            if res_data.get("doi_status") != "FOUND":
                continue
            meta = res_data.get("doi_meta")
            if not isinstance(meta, dict):
                continue
            b_doi = _normalize_secondary_doi(meta.get("doi") or ref.doi)
            if not b_doi:
                continue
            sec_dois = [
                d for d in (meta.get("secondary_dois") or []) if isinstance(d, str) and d
            ]
            raw_title = re.sub(r"<[^>]+>", " ", str(meta.get("title") or ref.title or ""))
            b_title = re.sub(r"\s+", " ", raw_title).strip()
            b_year = meta.get("year") if meta.get("year") is not None else ref.year
            b_pub_raw = str(meta.get("published_date") or "")
            b_updates = list(meta.get("crossref_updates") or [])

            if b_doi not in resolved_b_by_doi:
                resolved_b_by_doi[b_doi] = {
                    "doi": b_doi,
                    "title": b_title,
                    "year": int(b_year) if b_year is not None and str(b_year).isdigit() else None,
                    "published_date": b_pub_raw,
                    "secondary_dois": sorted(set(sec_dois)),
                    "crossref_updates": b_updates,
                }
            else:
                existing_b = resolved_b_by_doi[b_doi]
                existing_b["secondary_dois"] = sorted(set(existing_b["secondary_dois"]) | set(sec_dois))

        affected_b_entries: list[tuple[str, str, dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]] = []
        for b_doi in sorted(resolved_b_by_doi.keys()):
            b_info = resolved_b_by_doi[b_doi]
            retracted_ancestors: list[dict[str, Any]] = []
            eoc_ancestors: list[dict[str, Any]] = []
            for r_doi in b_info["secondary_dois"]:
                r_entry = rw_all_by_doi.get(r_doi)
                if r_entry is None:
                    continue
                r_status = str(r_entry.get("status", "")).strip().upper()
                # Exclusión obligatoria: ignorar REINSTATED o CORRECTION puro
                if r_status in ("REINSTATED", "CORRECTION"):
                    continue
                if r_status == "RETRACTED":
                    retracted_ancestors.append(r_entry)
                elif r_status == "EXPRESSION_OF_CONCERN":
                    eoc_ancestors.append(r_entry)

            if retracted_ancestors:
                retracted_ancestors.sort(key=lambda item: str(item.get("doi", "")))
                eoc_ancestors.sort(key=lambda item: str(item.get("doi", "")))
                first_r_doi = str(retracted_ancestors[0].get("doi", ""))
                affected_b_entries.append((b_doi, first_r_doi, b_info, retracted_ancestors, eoc_ancestors))

        # Orden determinista por (doi_b, doi_r)
        affected_b_entries.sort(key=lambda item: (item[0], item[1]))
        ref02c_hit = bool(affected_b_entries)

        for b_doi, _first_r_doi, b_info, retracted_ancestors, eoc_ancestors in affected_b_entries:
            b_year_val = b_info.get("year")
            b_year_label = str(b_year_val) if b_year_val else "año s/d"
            b_pub_date = _parse_iso_date_safe(str(b_info.get("published_date") or ""), fallback_year=b_year_val)
            b_title = str(b_info.get("title") or "")
            is_synthesis = _is_synthesis_or_guideline_title(b_title)

            chain_parts: list[str] = []
            r_dois_sorted: list[str] = []
            for r_entry in retracted_ancestors:
                r_doi = str(r_entry.get("doi") or "")
                r_dois_sorted.append(r_doi)
                r_ret_raw = str(r_entry.get("retraction_date") or r_entry.get("date") or "")
                r_ret_date = _parse_iso_date_safe(r_ret_raw)
                r_reason = str(r_entry.get("reason") or "").strip()

                lineage_status, years_uncorrected = _classify_zombie_lineage_status(
                    b_doi=b_doi,
                    b_pub_date=b_pub_date,
                    b_updates=b_info.get("crossref_updates") or [],
                    r_ret_date=r_ret_date,
                    rw_all_by_doi=rw_all_by_doi,
                    ref_date=ref_date,
                )

                r_desc = f"DOI: {r_doi}, retractado: {r_ret_raw or 'fecha s/d'}"
                if r_reason:
                    r_desc += f", motivo: {r_reason}"

                if lineage_status == "PRE_RETRACTACION_SIN_CORRECCION_EN_B" and years_uncorrected is not None:
                    status_note = (
                        f"lineage_status={lineage_status}; "
                        f"years_uncorrected_since_retraction={years_uncorrected:.1f} años "
                        "(aunque B se publicó antes de la retractación de R, B sigue activo en la literatura "
                        "sin corrección registrada pese a apoyarse en un trabajo retractado)"
                    )
                elif lineage_status == "POST_RETRACTACION_EN_B":
                    status_note = (
                        f"lineage_status={lineage_status} "
                        "(B se publicó con posterioridad a la fecha de retractación de R)"
                    )
                elif lineage_status == "PRE_RETRACTACION_CON_CORRECCION_EN_B":
                    status_note = (
                        f"lineage_status={lineage_status} "
                        "(menor prioridad informativa: B registra una corrección o actualización posterior a la retractación de R)"
                    )
                else:
                    status_note = (
                        f"lineage_status={lineage_status} "
                        "(fecha de publicación de B o fecha de retractación de R no disponible)"
                    )

                chain_parts.append(
                    f"Manuscrito -> B (DOI: {b_doi}, año={b_year_label}) -> R ({r_desc}) [{status_note}]"
                )

            impact_note = (
                "is_synthesis_or_guideline=True (evidencia sintetizada o guía clínica con mayor potencial "
                "de efecto dominó en decisiones de salud)"
                if is_synthesis
                else "is_synthesis_or_guideline=False"
            )
            eoc_note = ""
            if eoc_ancestors:
                eoc_list = ", ".join(str(item.get("doi") or "") for item in eoc_ancestors)
                eoc_note = (
                    f" Aviso separado (sin mezclar con retractaciones): B también cita "
                    f"{len(eoc_ancestors)} referencia(s) con Expression of Concern ({eoc_list})."
                )

            evidence_text = (
                "Linaje bibliográfico de segundo grado detectado: "
                + " ; ".join(chain_parts)
                + f". {impact_note}.{eoc_note} "
                "Revisión humana requerida: sin leer el texto completo de B no se confirma si B respaldó o refutó a R; "
                "verifique si las conclusiones de B dependen del artículo retractado."
            )

            findings.append(
                make_finding(
                    rule_id="REF-02c",
                    family=FamilyCode.REF.value,
                    layer="Capas 3-4",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.INFORMATIVO.value,
                    pattern_class=PatternClass.NEUTRO_INFORMATIVO.value,
                    location=f"Linaje bibliográfico (DOI B: {b_doi})",
                    evidence=evidence_text,
                    normalized_target=f"zombie_lineage:{b_doi}",
                    evidence_fingerprint=f"{b_doi}|" + ",".join(r_dois_sorted),
                    human_review_required=True,
                )
            )

        if not ref02c_hit:
            if not resolved_b_by_doi and (doi_lookup_errors > 0 or doi_budget_skipped > 0):
                not_verified.append(
                    RuleNotVerified(
                        "REF-02c",
                        "API_EXTERNA_NO_DISPONIBLE",
                        "No se pudieron resolver metadatos Crossref de referencias B para rastrear linaje secundario.",
                    )
                )
            else:
                passed.append("REF-02c")

    # --- REF-03: Coherencia cita-bibliografía y tasa extrema de autocitación vía carril aislado ---
    executed.append("REF-03")
    ref03_issue = False

    # 1. Citas numéricas en cuerpo que exceden el número total de referencias
    cited_nums: set[int] = set()
    for grp in re.findall(r"\[(\d+(?:\s*,\s*\d+)*)\]", body_without_refs):
        for num_s in grp.split(","):
            num_i = int(num_s.strip())
            if num_i <= 500:
                cited_nums.add(num_i)
    if cited_nums:
        missing_in_bib = sorted(n for n in cited_nums if n < 1 or n > len(refs))
        if missing_in_bib:
            ref03_issue = True
            findings.append(
                make_finding(
                    rule_id="REF-03",
                    family=FamilyCode.REF.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                    location=pkg.manuscript_name,
                    evidence=f"Citas numéricas en el texto sin entrada correspondiente en bibliografía: {missing_in_bib} (total bibliografía={len(refs)}).",
                    normalized_target=f"{pkg.manuscript_name}:orphan_citations",
                    evidence_fingerprint=str(missing_in_bib),
                )
            )

    # 2. Tasa de autocitación (> 35% con >= 10 refs) usando exclusivamente carril aislado ING-02
    manuscript_surnames = {
        tok
        for author in identity_lane.authors
        for tok in author.surname_tokens
        if len(tok) >= 3
    }
    if len(refs) >= min_refs_self and manuscript_surnames:
        self_count = 0
        num_prefix_re = re.compile(r"^(?:\[\d+\]|\d+[\.\)])\s+")
        for ref in refs:
            # Revisar bloque de autores de la referencia (quitando numeración inicial)
            body_clean = num_prefix_re.sub("", ref.raw).strip()
            author_part = strip_diacritics(body_clean.split(".")[0]).lower()
            ref_tokens = set(re.findall(r"[a-z]{3,}", author_part))
            if ref.first_author_surname:
                ref_tokens.add(ref.first_author_surname)
            if manuscript_surnames & ref_tokens:
                self_count += 1
        rate = self_count / len(refs)
        if rate > max_self_rate:
            ref03_issue = True
            findings.append(
                make_finding(
                    rule_id="REF-03",
                    family=FamilyCode.REF.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                    location=f"{pkg.manuscript_name} (Bibliografía)",
                    evidence=(
                        f"Tasa elevada de autocitación detectada por intersección ciega (carril ING-02): "
                        f"{self_count}/{len(refs)} ({rate * 100:.1f} %, umbral={max_self_rate * 100:.0f} %)."
                    ),
                    normalized_target=f"{pkg.manuscript_name}:self_citation_rate",
                    evidence_fingerprint=f"{self_count}/{len(refs)}",
                )
            )

    if not ref03_issue:
        passed.append("REF-03")

    return findings, executed, passed, not_applicable, not_verified
