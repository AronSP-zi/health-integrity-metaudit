"""Anonimización ciega (ING-02) y carril aislado de identidad compartido por ING-11 y REF-03."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field


ORCID_PATTERN = re.compile(r"\b(\d{4}-\d{4}-\d{4}-\d{3}[\dXx])\b")

_AFFILIATION_LINE_RE = re.compile(
    r"(?:^|\n)\s*(?:\d+\s*)?(?:affiliations?|afiliaci[oó]n(?:es)?|department\s+of|departamento\s+de|"
    r"faculty\s+of|facultad\s+de|university|universidad|hospital|instituto|institute|"
    r"school\s+of\s+medicine|centro\s+m[eé]dico|medical\s+oncology|oncology\s+institute|"
    r"cancer\s+cent(?:er|re)|clinical\s+cent(?:er|re)|breast\s+unit)[^\n]*",
    re.IGNORECASE,
)

_AUTHOR_LINE_RE = re.compile(
    r"^\s*(?:authors?|autores?)\s*:\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)

_CORRESPONDENCE_RE = re.compile(
    r"^\s*(?:correspondence|correspondencia|corresponding\s+author|autor\s+corresponsal)\s*:.*$",
    re.IGNORECASE | re.MULTILINE,
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RUT_CANDIDATE_RE = re.compile(r"\b(\d{1,2}\.?\d{3}\.?\d{3}-[\dKk])\b")
_PHONE_INTL_RE = re.compile(r"(?<!\d)\+\d{1,3}[\s-]?(?:\(\d{1,4}\)[\s-]?)?\d{1,4}(?:[\s-]\d{2,4}){1,3}(?!\d)")
_PHONE_LABELED_RE = re.compile(
    r"(\b(?:tel(?:[eé]fono)?|phone|cel(?:ular)?|m[oó]vil|fax)\s*[:.]?\s*)(?:\+?\d[\d\s().\-]{6,18}\d)",
    re.IGNORECASE,
)
_PHONE_PARENS_RE = re.compile(r"(?<!\d)\(\d{2,4}\)\s*\d{3,4}[\s-]\d{4}(?!\d)")


def _validate_chilean_rut_mod11(rut_str: str) -> bool:
    """Valida dígito verificador de RUT chileno (Módulo 11) para redactar solo RUTs reales sin dañar IDs científicos."""
    cleaned = re.sub(r"[.\s]", "", rut_str.strip()).upper()
    m = re.match(r"^(\d{7,8})-([\dK])$", cleaned)
    if not m:
        return False
    body, dv = m.group(1), m.group(2)
    total = 0
    factor = 2
    for ch in reversed(body):
        total += int(ch) * factor
        factor = 2 if factor == 7 else factor + 1
    rem = 11 - (total % 11)
    expected = "0" if rem == 11 else ("K" if rem == 10 else str(rem))
    return dv == expected


def strip_diacritics(text: str) -> str:
    """Normaliza diacríticos (á -> a, ñ -> n) manteniendo determinismo."""
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def extract_surname_tokens(full_name: str) -> list[str]:
    """Extrae tokens de apellido normalizados soportando dobles apellidos hispanos e iniciales."""
    cleaned = re.sub(r"\(.*?\)", "", full_name)
    cleaned = re.sub(r"https?://orcid\.org/\S+", "", cleaned, flags=re.IGNORECASE)
    cleaned = ORCID_PATTERN.sub("", cleaned)
    cleaned = re.sub(r"[^A-Za-zÁÉÍÓÚáéíóúÑñÜü\s'-]", " ", cleaned).strip()
    if not cleaned:
        return []
    parts = [p for p in cleaned.split() if len(p) > 1 or p.endswith(".")]
    # Quita prefijos académicos
    titles = {"dr", "dra", "prof", "md", "phd", "msc", "lic"}
    parts = [p for p in parts if strip_diacritics(p).lower().rstrip(".") not in titles]
    if not parts:
        return []
    if len(parts) == 1:
        return [strip_diacritics(parts[0]).lower()]
    # Si hay formato "Nombre Apellido1 Apellido2" o "A. B. Salinas Pérez", tomar los últimos 1-2 tokens largos
    particles = {"de", "del", "la", "las", "los", "van", "von", "da", "dos", "san"}
    non_initials = [p for p in parts if not (len(p.rstrip(".")) == 1)]
    if len(non_initials) >= 3:
        candidate_tokens = non_initials[-2:]
    elif len(non_initials) == 2:
        candidate_tokens = [non_initials[-1]]
    else:
        candidate_tokens = [parts[-1]]
    result = [
        strip_diacritics(tok).lower()
        for tok in candidate_tokens
        if strip_diacritics(tok).lower() not in particles and len(tok) > 1
    ]
    return result or [strip_diacritics(parts[-1]).lower()]


@dataclass
class AuthorIdentityRecord:
    raw_name: str
    normalized_name: str
    surname_tokens: list[str]
    orcid: str | None = None


@dataclass
class IsolatedIdentityLane:
    """Carril aislado de identidad: accesible exclusivamente por ING-11 y REF-03."""

    authors: list[AuthorIdentityRecord] = field(default_factory=list)
    orcids_found: list[str] = field(default_factory=list)
    has_institutional_affiliation: bool = False


@dataclass
class AnonymizationResult:
    anonymized_text: str
    anonymized_sections: dict[str, str]
    identity_lane: IsolatedIdentityLane
    redactions_count: int


def anonymize_manuscript(
    full_text: str,
    sections: dict[str, str],
    first_page_text: str = "",
) -> AnonymizationResult:
    """Ejecuta ING-02: extrae autores/ORCID/presencia binaria de afiliación y anonimiza texto y secciones."""
    header = sections.get("header", "")
    # Si header está vacío, usar los primeros 2500 caracteres como bloque de encabezado
    header_scope = header if header.strip() else full_text[:2500]
    affiliation_scope = header_scope + ("\n" + first_page_text if first_page_text else "")

    has_affiliation = bool(_AFFILIATION_LINE_RE.search(affiliation_scope))
    authors: list[AuthorIdentityRecord] = []
    orcids_seen: list[str] = []

    def _add_orcid(oid: str) -> str:
        norm = oid.upper()
        if norm not in orcids_seen:
            orcids_seen.append(norm)
        return norm

    # 1. Extraer desde líneas explícitas "Authors: ..." / "Autores: ..."
    author_matches = list(_AUTHOR_LINE_RE.finditer(header_scope))
    for match in author_matches:
        raw_line = match.group(1)
        # Separar autores por ';' o ',' (evitando cortar dentro de paréntesis)
        entries = [e.strip() for e in re.split(r"\s*;\s*|\s*,\s*(?![^()]*\))", raw_line) if e.strip()]
        for entry in entries:
            oid_m = ORCID_PATTERN.search(entry)
            oid = _add_orcid(oid_m.group(1)) if oid_m else None
            name_clean = ORCID_PATTERN.sub("", entry)
            name_clean = re.sub(r"\(\s*(?:ORCID\s*:?\s*)?\)", "", name_clean, flags=re.IGNORECASE)
            name_clean = re.sub(r"https?://orcid\.org/\S*", "", name_clean, flags=re.IGNORECASE)
            name_clean = re.sub(r"[\d*†‡]+$", "", name_clean).strip(" ,;:-()")
            if name_clean:
                authors.append(
                    AuthorIdentityRecord(
                        raw_name=name_clean,
                        normalized_name=strip_diacritics(name_clean).lower(),
                        surname_tokens=extract_surname_tokens(name_clean),
                        orcid=oid,
                    )
                )

    # 2. Capturar cualquier ORCID adicional presente en el encabezado o declaraciones de autoría
    declarations_scope = header_scope + "\n" + sections.get("declarations", "")
    for oid_m in ORCID_PATTERN.finditer(declarations_scope):
        oid = _add_orcid(oid_m.group(1))
        if not any(a.orcid == oid for a in authors):
            # Buscar nombre inmediatamente anterior al ORCID en la misma línea
            line_start = declarations_scope.rfind("\n", 0, oid_m.start()) + 1
            prefix = declarations_scope[line_start : oid_m.start()].strip(" :-(\t")
            prefix = re.sub(r"^(?:author|autor|orcid)\s*:?\s*", "", prefix, flags=re.IGNORECASE).strip()
            prefix = re.sub(r"https?://orcid\.org/?$", "", prefix, flags=re.IGNORECASE).strip(" :-(\t")
            if prefix and len(prefix.split()) <= 6:
                authors.append(
                    AuthorIdentityRecord(
                        raw_name=prefix,
                        normalized_name=strip_diacritics(prefix).lower(),
                        surname_tokens=extract_surname_tokens(prefix),
                        orcid=oid,
                    )
                )
            else:
                authors.append(
                    AuthorIdentityRecord(
                        raw_name="",
                        normalized_name="",
                        surname_tokens=[],
                        orcid=oid,
                    )
                )

    # 3. Redactar bloque de identidad y PII (RUT Mod-11, correos, teléfonos) en texto principal y TODAS las secciones
    redactions = 0

    def _redact_ruts(text_in: str) -> tuple[str, int]:
        count = 0

        def _repl(m: re.Match[str]) -> str:
            nonlocal count
            if _validate_chilean_rut_mod11(m.group(1)):
                count += 1
                return "[REDACTED_RUT]"
            return m.group(0)

        return _RUT_CANDIDATE_RE.sub(_repl, text_in), count

    def _redact_text(text_in: str, *, redact_affiliations: bool = True) -> str:
        nonlocal redactions
        out = text_in
        out, n1 = _AUTHOR_LINE_RE.subn("Authors: [REDACTED_AUTHOR_BLOCK]", out)
        n2 = 0
        if redact_affiliations:
            out, n2 = _AFFILIATION_LINE_RE.subn("\n[REDACTED_AFFILIATION]", out)
        out, n3 = _CORRESPONDENCE_RE.subn("[REDACTED_CORRESPONDENCE]", out)
        out, n4 = _EMAIL_RE.subn("[REDACTED_EMAIL]", out)
        out, n5 = _redact_ruts(out)
        out, n6 = _PHONE_LABELED_RE.subn(r"\1[REDACTED_PHONE]", out)
        out, n7 = _PHONE_INTL_RE.subn("[REDACTED_PHONE]", out)
        out, n8 = _PHONE_PARENS_RE.subn("[REDACTED_PHONE]", out)
        redactions += n1 + n2 + n3 + n4 + n5 + n6 + n7 + n8
        return out

    anon_sections: dict[str, str] = {}
    for sec_key, sec_val in sections.items():
        anon_sections[sec_key] = _redact_text(
            sec_val,
            redact_affiliations=(sec_key != "references"),
        )

    anon_full = _redact_text(full_text, redact_affiliations=True)

    lane = IsolatedIdentityLane(
        authors=authors,
        orcids_found=sorted(orcids_seen),
        has_institutional_affiliation=has_affiliation,
    )

    return AnonymizationResult(
        anonymized_text=anon_full,
        anonymized_sections=anon_sections,
        identity_lane=lane,
        redactions_count=redactions,
    )
