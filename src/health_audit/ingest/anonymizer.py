"""Anonimización ciega (ING-02) y carril aislado de identidad compartido por ING-11 y REF-03."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any


from health_audit.checks.pii_global import (
    BSN_CANDIDATE_RE,
    CODICE_FISCALE_RE,
    CPF_FORMATTED_RE,
    CURP_CANDIDATE_RE,
    DNI_NIE_CANDIDATE_RE,
    IBAN_CANDIDATE_RE,
    INSTITUTIONAL_AUTHOR_CONTEXT_RE,
    MRN_LABELED_RE,
    NHS_CANDIDATE_RE,
    PATIENT_PROSE_CONTEXT_RE,
    POSTAL_ADDRESS_RE,
    RUT_CANDIDATE_RE,
    SIN_CANDIDATE_RE,
    SSN_CANDIDATE_RE,
    get_scientific_code_spans,
    overlaps_any_span,
    validate_br_cpf,
    validate_ca_sin,
    validate_chilean_rut,
    validate_es_dni_nie,
    validate_iban,
    validate_it_codice_fiscale,
    validate_mx_curp,
    validate_nl_bsn,
    validate_uk_nhs_number,
    validate_us_ssn,
)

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
_PHONE_INTL_RE = re.compile(r"(?<!\d)\+\d{1,3}[\s-]?(?:\(\d{1,4}\)[\s-]?)?\d{1,4}(?:[\s.-]\d{2,7}){1,3}(?!\d)")
_PHONE_LABELED_RE = re.compile(
    r"(\b(?:tel(?:[eé]fono)?|phone|cel(?:ular)?|m[oó]vil|fax)\s*[:.]?\s*)(?:\+?\d[\d\s().\-]{6,18}\d)",
    re.IGNORECASE,
)
_PHONE_PARENS_RE = re.compile(r"(?<!\d)\(\d{2,4}\)\s*\d{3,4}[\s-]\d{4}(?!\d)")
_NHS_CTX_RE = re.compile(r"(?<![A-Za-z])NHS(?:[\s_-]*(?:number|no\.?|#|id))?(?![A-Za-z])", re.IGNORECASE)
_BSN_CTX_RE = re.compile(r"(?<![A-Za-z])(?:BSN|burgerservicenummer)(?![A-Za-z])", re.IGNORECASE)
_SIN_CTX_RE = re.compile(r"(?<![A-Za-z])(?:SIN|social\s+insurance\s+number|NAS)(?![A-Za-z])", re.IGNORECASE)
_DNI_CTX_RE = re.compile(r"(?<![A-Za-z])(?:DNI|NIE)(?![A-Za-z])", re.IGNORECASE)


def _redact_validated(
    text_in: str,
    pattern: re.Pattern[str],
    validator: Any,
    token: str,
    context_re: re.Pattern[str] | None = None,
) -> tuple[str, int]:
    count = 0
    sci_spans = get_scientific_code_spans(text_in)

    def _repl(m: re.Match[str]) -> str:
        nonlocal count
        if overlaps_any_span(m.start(), m.end(), sci_spans):
            return m.group(0)
        if context_re is not None:
            win = text_in[max(0, m.start() - 60) : min(len(text_in), m.end() + 60)]
            if not context_re.search(win):
                return m.group(0)
        if validator(m.group(1)):
            count += 1
            return token
        return m.group(0)

    return pattern.sub(_repl, text_in), count


def _redact_mrn(text_in: str) -> tuple[str, int]:
    count = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal count
        if sum(ch.isdigit() for ch in m.group(2)) >= 3:
            count += 1
            return f"{m.group(1)}: [REDACTED_MRN]"
        return m.group(0)

    return MRN_LABELED_RE.sub(_repl, text_in), count


def _redact_patient_addresses(text_in: str) -> tuple[str, int]:
    count = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal count
        win = text_in[max(0, m.start() - 120) : min(len(text_in), m.end() + 120)]
        if INSTITUTIONAL_AUTHOR_CONTEXT_RE.search(win):
            return m.group(0)
        if PATIENT_PROSE_CONTEXT_RE.search(win):
            count += 1
            return "[REDACTED_ADDRESS]"
        return m.group(0)

    return POSTAL_ADDRESS_RE.sub(_repl, text_in), count


def redact_pii_text(text_in: str, *, redact_affiliations: bool = True) -> tuple[str, int]:
    """Redacta bloques de identidad y PII global (IDs validados, MRN, correos, teléfonos y domicilios de paciente)."""
    out = text_in
    out, n1 = _AUTHOR_LINE_RE.subn("Authors: [REDACTED_AUTHOR_BLOCK]", out)
    n2 = 0
    if redact_affiliations:
        out, n2 = _AFFILIATION_LINE_RE.subn("\n[REDACTED_AFFILIATION]", out)
    out, n3 = _CORRESPONDENCE_RE.subn("[REDACTED_CORRESPONDENCE]", out)
    out, n4 = _EMAIL_RE.subn("[REDACTED_EMAIL]", out)
    out, n5 = _redact_validated(out, RUT_CANDIDATE_RE, validate_chilean_rut, "[REDACTED_RUT]")
    out, n6 = _redact_validated(out, SSN_CANDIDATE_RE, validate_us_ssn, "[REDACTED_SSN]")
    out, n7 = _redact_validated(out, CPF_FORMATTED_RE, validate_br_cpf, "[REDACTED_CPF]")
    out, n8 = _redact_validated(out, CURP_CANDIDATE_RE, validate_mx_curp, "[REDACTED_CURP]")
    out, n9 = _redact_validated(out, CODICE_FISCALE_RE, validate_it_codice_fiscale, "[REDACTED_CODICE_FISCALE]")
    out, n10 = _redact_validated(out, IBAN_CANDIDATE_RE, validate_iban, "[REDACTED_IBAN]")
    out, n11 = _redact_validated(out, NHS_CANDIDATE_RE, validate_uk_nhs_number, "[REDACTED_NHS]", _NHS_CTX_RE)
    out, n12 = _redact_validated(out, BSN_CANDIDATE_RE, validate_nl_bsn, "[REDACTED_BSN]", _BSN_CTX_RE)
    out, n13 = _redact_validated(out, SIN_CANDIDATE_RE, validate_ca_sin, "[REDACTED_SIN]", _SIN_CTX_RE)
    out, n14 = _redact_validated(out, DNI_NIE_CANDIDATE_RE, validate_es_dni_nie, "[REDACTED_DNI]", _DNI_CTX_RE)
    out, n15 = _redact_mrn(out)
    out, n16 = _redact_patient_addresses(out)
    out, n17 = _PHONE_LABELED_RE.subn(r"\1[REDACTED_PHONE]", out)
    out, n18 = _PHONE_INTL_RE.subn("[REDACTED_PHONE]", out)
    out, n19 = _PHONE_PARENS_RE.subn("[REDACTED_PHONE]", out)
    total = (
        n1 + n2 + n3 + n4 + n5 + n6 + n7 + n8 + n9
        + n10 + n11 + n12 + n13 + n14 + n15 + n16 + n17 + n18 + n19
    )
    return out, total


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

    # 3. Redactar bloque de identidad y PII global (IDs validados, MRN, correos, teléfonos) en texto y TODAS las secciones
    redactions = 0
    anon_sections: dict[str, str] = {}
    for sec_key, sec_val in sections.items():
        red_val, n_sec = redact_pii_text(
            sec_val,
            redact_affiliations=(sec_key != "references"),
        )
        anon_sections[sec_key] = red_val
        redactions += n_sec

    anon_full, n_full = redact_pii_text(full_text, redact_affiliations=True)
    redactions += n_full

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
