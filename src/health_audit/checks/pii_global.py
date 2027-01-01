"""Validadores deterministas globales de PII, filtros de contexto y enmascaramiento (ING-06 / ING-02).

Nota: Este módulo realiza un cribado determinista de apoyo para detectar posibles datos
personales identificables en manuscritos y tablas adjuntas; NO constituye auditoría ni
certificación legal de cumplimiento GDPR, HIPAA ni normativa local equivalente.
"""

from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------------------
# Constantes de exclusión científica, contexto legítimo y anti-ejemplos
# ---------------------------------------------------------------------------

LEGAL_SCREENING_DISCLAIMER = (
    "Cribado determinista de apoyo; no constituye certificación legal GDPR/HIPAA."
)

# Códigos científicos legítimos que nunca deben confundirse con PII
_SCIENTIFIC_CODE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b\d{4}-\d{4}-\d{4}-\d{3}[\dXx]\b"),  # ORCID
    re.compile(r"\bNCT\d{8}\b", re.IGNORECASE),  # ClinicalTrials.gov
    re.compile(r"\bISRCTN\d{7,10}\b", re.IGNORECASE),  # ISRCTN
    re.compile(r"\bCRD420\d{7,12}\b", re.IGNORECASE),  # PROSPERO
    re.compile(r"\bPMID\s*:?\s*\d{6,10}\b", re.IGNORECASE),  # PubMed ID
    re.compile(r"\bPMCID?\s*:?\s*PMC\d{5,10}\b", re.IGNORECASE),  # PMC ID
    re.compile(r"\b10\.\d{4,9}/[-._;()/:A-Za-z0-9]+\b", re.IGNORECASE),  # DOI
    re.compile(r"\bISBN(?:-1[03])?\s*:?\s*[0-9Xx\- ]{10,20}\b", re.IGNORECASE),  # ISBN
    re.compile(r"\bISSN\s*:?\s*\d{4}-\d{3}[\dXx]\b", re.IGNORECASE),  # ISSN
)

# Marcadores de ejemplo/sintético en ventana ±120 caracteres
EXAMPLE_SYNTHETIC_RE = re.compile(
    r"(?:\be\.g\.|\bfor\s+example\b|\bexample\b|\bdummy\b|\bplaceholder\b|\bsynthetic\b|\bsimulated\b|"
    r"\bfictitious\b|\bejemplo\b|\bfictici[oa]\b|\bsimulad[oa]\b|\bsint[eé]tic[oa]\b|"
    r"\bjohn\s+doe\b|\bjane\s+doe\b|\bexample\.(?:org|com|net)\b)",
    re.IGNORECASE,
)

# Contexto institucional/editorial/autoría que excluye correos, teléfonos y direcciones
INSTITUTIONAL_AUTHOR_CONTEXT_RE = re.compile(
    r"\b(?:correspondence|corresponding\s+author|autor\s+corresponsal|affiliations?|afiliaci[oó]n(?:es)?|"
    r"department\s+of|departamento\s+de|university|universidad|universidade|universit[eé]|universit[aà]|"
    r"universit[aä]t|faculty\s+of|facultad\s+de|school\s+of\s+medicine|medical\s+school|college\s+of|"
    r"hospital|instituto|institute|research\s+cent(?:er|re)|clinical\s+cent(?:er|re)|"
    r"ethics\s+committee|ethical\s+committee|comit[eé]\s+de\s+[eé]tica|institutional\s+review\s+board|\bIRB\b|"
    r"\bIACUC\b|editorial\s+office|publisher|reprints)\b",
    re.IGNORECASE,
)

# Contexto explícito de paciente/participante requerido para correo/teléfono/dirección en prosa del cuerpo
PATIENT_PROSE_CONTEXT_RE = re.compile(
    r"\b(?:patient(?:'s)?|participant(?:'s)?|subject(?:'s)?|case(?:\s+report|\s+presentation|\s+\d+)?|"
    r"paciente|participante|sujeto|home\s+address|domicilio|direcci[oó]n\s+personal|"
    r"residing\s+at|resided\s+at|lived\s+at|living\s+at|personal\s+phone|personal\s+email|"
    r"tel[eé]fono\s+personal|correo\s+personal)\b",
    re.IGNORECASE,
)

# Columnas PII multi-idioma en tablas/CSV/XLSX adjuntos
PII_NAME_COL_RE = re.compile(
    r"(?:^|[_\-\s])(?:patient_?name|nombre_?paciente|nome_?paciente|full_?name|nombre_?completo|"
    r"apellido|surname|nom_?patient|patientenname)(?:$|[_\-\s])",
    re.IGNORECASE,
)
PII_DATE_COL_RE = re.compile(
    r"(?:^|[_\-\s])(?:dob|date_?of_?birth|fecha_?nacimiento|data_?nascimento|birth_?date|"
    r"geburtsdatum|admission(?:_?date)?|ingreso|discharge(?:_?date)?|alta)(?:$|[_\-\s])",
    re.IGNORECASE,
)
PII_PHONE_COL_RE = re.compile(
    r"(?:^|[_\-\s])(?:phone|tel[eé]fono|telefone|celular|mobile|m[oó]vil|contact_?number)(?:$|[_\-\s])",
    re.IGNORECASE,
)
PII_EMAIL_COL_RE = re.compile(
    r"(?:^|[_\-\s])(?:e?_?mail|correo(?:_?electronico)?)(?:$|[_\-\s])",
    re.IGNORECASE,
)
PII_ADDRESS_COL_RE = re.compile(
    r"(?:^|[_\-\s])(?:home_?address|address|direcci[oó]n|direccion|domicilio|endere[cç]o|adresse|street_?address)(?:$|[_\-\s])",
    re.IGNORECASE,
)
PII_MRN_COL_RE = re.compile(
    r"(?:^|[_\-\s])(?:mrn|medical_?record(?:_?number|_?no)?|historia_?cl[ií]nica|ficha_?cl[ií]nica|"
    r"prontu[aá]rio|hospital_?id|chart_?number)(?:$|[_\-\s])",
    re.IGNORECASE,
)
PII_NATIONAL_ID_COL_RE = re.compile(
    r"(?:^|[_\-\s])(?:rut(?:_?paciente)?|run|ssn|cpf|dni|nie|nhs(?:_?number|_?no)?|curp|"
    r"codice_?fiscale|bsn|sin|iban|national_?id)(?:$|[_\-\s])",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Expresiones regulares de extracción
# ---------------------------------------------------------------------------

RUT_CANDIDATE_RE = re.compile(r"\b(\d{1,2}\.?\d{3}\.?\d{3}-[\dKk])\b")
SSN_CANDIDATE_RE = re.compile(r"\b(\d{3}-\d{2}-\d{4})\b")
NHS_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{3}[\s-]?\d{3}[\s-]?\d{4})(?!\d)")
DNI_NIE_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])([XYZxyz]?\d{7,8}[\s-]?[A-Za-z])(?![A-Za-z0-9])")
CPF_FORMATTED_RE = re.compile(r"\b(\d{3}\.\d{3}\.\d{3}-\d{2})\b")
CPF_RAW_RE = re.compile(r"(?<!\d)(\d{11})(?!\d)")
CURP_CANDIDATE_RE = re.compile(
    r"\b([A-Z][AEIOUX][A-Z]{2}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[HMX]"
    r"(?:AS|BC|BS|CC|CS|CH|CL|CM|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TS|TL|VZ|YN|ZS|NE)"
    r"[B-DF-HJ-NP-TV-Z]{3}[A-Z0-9]\d)\b"
)
CODICE_FISCALE_RE = re.compile(r"\b([A-Z]{6}\d{2}[ABCDEHLMPRST]\d{2}[A-Z]\d{3}[A-Z])\b")
BSN_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{4}[.\s]?\d{2}[.\s]?\d{3}|\d{8,9})(?!\d)")
SIN_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{3}[\s-]?\d{3}[\s-]?\d{3})(?!\d)")
IBAN_CANDIDATE_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?)\b")

MRN_LABELED_RE = re.compile(
    r"\b(MRN|Medical\s+Record\s+(?:Number|No\.?|#)|Historia\s+Cl[ií]nica|Ficha\s+Cl[ií]nica|"
    r"Prontu[aá]rio(?:\s+M[eé]dico)?|Hospital\s+ID)\s*(?:[:#=-]|\bno\.?\s*)\s*([A-Z0-9][A-Z0-9\-/]{3,20})\b",
    re.IGNORECASE,
)

EMAIL_PII_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
PHONE_E164_RE = re.compile(r"(?<!\d)(\+\d{1,3}[\s-]?(?:\(\d{1,4}\)[\s-]?)?\d{1,4}(?:[\s.-]\d{2,7}){1,3})(?!\d)")
PHONE_GENERAL_RE = re.compile(
    r"(?<!\d)((?:\+\d{1,3}[\s-]?)?(?:\(\d{2,4}\)[\s-]?\d{3,4}[\s.-]\d{4}|\d{3}[\s.-]\d{3}[\s.-]\d{4}))(?!\d)"
)
EXACT_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})\b")

# Direcciones postales multilingües: formato anglosajón ("123 Oak Street") o latino/europeo ("Calle Mayor 45", "Rua das Flores 120", "Berliner Straße 14")
_STREET_SUFFIX_EN = r"(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Drive|Dr\.?|Lane|Ln\.?|Court|Ct\.?|Way|Place|Pl\.?)"
_STREET_PREFIX_LAT = r"(?:Calle|Av\.?|Avenida|Pasaje|Carrera|Rua|Rue|Via|Viale|Piazza)"
_STREET_SUFFIX_DE = r"(?:Stra(?:ß|ss)e|Str\.?|Allee|Weg|Platz)"

POSTAL_ADDRESS_RE = re.compile(
    rf"(?:"
    rf"\b\d{{1,5}}\s+[A-ZÁÉÍÓÚÑÜ][A-Za-zÁÉÍÓÚáéíóúÑñÜü'\-]{{1,25}}(?:\s+[A-ZÁÉÍÓÚÑÜ][A-Za-zÁÉÍÓÚáéíóúÑñÜü'\-]{{1,25}}){{0,2}}\s+{_STREET_SUFFIX_EN}\b"
    rf"|\b\d{{1,5}},?\s+{_STREET_PREFIX_LAT}\s+(?:de\s+|del\s+|da\s+|das\s+|do\s+|dos\s+|des\s+|d'|la\s+|las\s+|los\s+)?[A-ZÁÉÍÓÚÑÜ][A-Za-zÁÉÍÓÚáéíóúÑñÜü'\-]{{1,25}}(?:\s+[A-Za-zÁÉÍÓÚáéíóúÑñÜü'\-]{{1,25}}){{0,3}}\b"
    rf"|\b{_STREET_PREFIX_LAT}\s+(?:de\s+|del\s+|da\s+|das\s+|do\s+|dos\s+|des\s+|d'|la\s+|las\s+|los\s+)?[A-ZÁÉÍÓÚÑÜ][A-Za-zÁÉÍÓÚáéíóúÑñÜü'\-]{{1,25}}(?:\s+[A-Za-zÁÉÍÓÚáéíóúÑñÜü'\-]{{1,25}}){{0,3}},?\s+(?:No\.?\s*|N°\s*|#\s*)?\d{{1,5}}\b"
    rf"|\b[A-ZÄÖÜ][A-Za-zäöüßÄÖÜ\-]{{2,30}}(?:\s+)?{_STREET_SUFFIX_DE}\s+\d{{1,5}}[A-Za-z]?\b"
    rf")",
)

_NHS_CONTEXT_RE = re.compile(r"(?<![A-Za-z])NHS(?:[\s_-]*(?:number|no\.?|#|id))?(?![A-Za-z])", re.IGNORECASE)
_BSN_CONTEXT_RE = re.compile(r"(?<![A-Za-z])(?:BSN|burgerservicenummer)(?![A-Za-z])", re.IGNORECASE)
_SIN_CONTEXT_RE = re.compile(r"(?<![A-Za-z])(?:SIN|social\s+insurance\s+number|NAS)(?![A-Za-z])", re.IGNORECASE)
_CPF_CONTEXT_RE = re.compile(r"(?<![A-Za-z])CPF(?![A-Za-z])", re.IGNORECASE)
_DNI_CONTEXT_RE = re.compile(r"(?<![A-Za-z])(?:DNI|NIE|documento\s+nacional\s+de\s+identidad)(?![A-Za-z])", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Validadores matemáticos reales
# ---------------------------------------------------------------------------

def validate_chilean_rut(rut: str) -> bool:
    """Valida dígito verificador de RUT/RUN chileno (Módulo 11 exacto)."""
    cleaned = re.sub(r"[.\s]", "", rut.strip()).upper()
    m = re.match(r"^(\d{6,8})-([\dK])$", cleaned)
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


def validate_us_ssn(ssn: str) -> bool:
    """Valida formato SSN de EE. UU. excluyendo rangos oficialmente inválidos (000, 666, 900+, GG=00, SSSS=0000)."""
    m = re.match(r"^(\d{3})-(\d{2})-(\d{4})$", ssn.strip())
    if not m:
        return False
    area, group, serial = m.group(1), m.group(2), m.group(3)
    if area in ("000", "666") or int(area) >= 900:
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def validate_uk_nhs_number(raw: str) -> bool:
    """Valida NHS Number del Reino Unido (10 dígitos, Módulo 11 oficial; resto 10 inválido)."""
    digits = re.sub(r"[\s-]", "", raw.strip())
    if len(digits) != 10 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = sum(int(digits[i]) * (10 - i) for i in range(9))
    check = 11 - (total % 11)
    if check == 11:
        check = 0
    if check == 10:
        return False
    return check == int(digits[9])


_ES_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def validate_es_dni_nie(raw: str) -> bool:
    """Valida DNI (8 dígitos + letra) y NIE (X/Y/Z + 7 dígitos + letra) de España (Módulo 23)."""
    cleaned = re.sub(r"[\s-]", "", raw.strip()).upper()
    m = re.match(r"^([XYZ]?)(\d{7,8})([A-Z])$", cleaned)
    if not m:
        return False
    prefix, num_part, letter = m.group(1), m.group(2), m.group(3)
    if prefix:
        if len(num_part) != 7:
            return False
        lead = {"X": "0", "Y": "1", "Z": "2"}[prefix]
        number = int(lead + num_part)
    else:
        if len(num_part) != 8:
            return False
        number = int(num_part)
    return _ES_DNI_LETTERS[number % 23] == letter


def validate_br_cpf(raw: str) -> bool:
    """Valida CPF de Brasil mediante doble dígito verificador Módulo 11 (Receita Federal)."""
    digits = re.sub(r"[.\-\s]", "", raw.strip())
    if len(digits) != 11 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    nums = [int(c) for c in digits]
    s1 = sum(nums[i] * (10 - i) for i in range(9))
    d1 = (s1 * 10) % 11
    if d1 == 10:
        d1 = 0
    if d1 != nums[9]:
        return False
    s2 = sum(nums[i] * (11 - i) for i in range(10))
    d2 = (s2 * 10) % 11
    if d2 == 10:
        d2 = 0
    return d2 == nums[10]


def validate_mx_curp(raw: str) -> bool:
    """Valida estructura estricta RENAPO de CURP mexicano (18 caracteres + fecha calendario + entidad)."""
    cleaned = raw.strip().upper()
    if not CURP_CANDIDATE_RE.fullmatch(cleaned):
        return False
    yy = int(cleaned[4:6])
    mm = int(cleaned[6:8])
    dd = int(cleaned[8:10])
    # Validar que el día exista en el mes (usando año bisiesto 2000 para Feb 29)
    max_day = calendar.monthrange(2000 if yy % 4 == 0 else 2001, mm)[1]
    return 1 <= dd <= max_day


_CF_ODD_MAP: dict[str, int] = {
    "0": 1, "1": 0, "2": 5, "3": 7, "4": 9, "5": 13, "6": 15, "7": 17, "8": 19, "9": 21,
    "A": 1, "B": 0, "C": 5, "D": 7, "E": 9, "F": 13, "G": 15, "H": 17, "I": 19, "J": 21,
    "K": 2, "L": 4, "M": 18, "N": 20, "O": 11, "P": 3, "Q": 6, "R": 8, "S": 12, "T": 14,
    "U": 16, "V": 10, "W": 22, "X": 25, "Y": 24, "Z": 23,
}
_CF_EVEN_MAP: dict[str, int] = {
    **{str(i): i for i in range(10)},
    **{chr(ord("A") + i): i for i in range(26)},
}
_CF_MONTH_MAX_DAYS: dict[str, int] = {
    "A": 31, "B": 29, "C": 31, "D": 30, "E": 31, "H": 30,
    "L": 31, "M": 31, "P": 30, "R": 31, "S": 30, "T": 31,
}


def validate_it_codice_fiscale(raw: str) -> bool:
    """Valida Codice Fiscale italiano (16 caracteres + fecha/sexo + carácter de control Mod 26)."""
    cleaned = raw.strip().upper()
    if not CODICE_FISCALE_RE.fullmatch(cleaned):
        return False
    month_code = cleaned[8]
    day_val = int(cleaned[9:11])
    if 41 <= day_val <= 71:
        day_val -= 40
    if not (1 <= day_val <= _CF_MONTH_MAX_DAYS[month_code]):
        return False
    total = 0
    for idx, ch in enumerate(cleaned[:15]):
        # Posiciones 1-indexadas impares -> idx par (0, 2, ...)
        total += _CF_ODD_MAP[ch] if (idx % 2 == 0) else _CF_EVEN_MAP[ch]
    expected = chr(ord("A") + (total % 26))
    return cleaned[15] == expected


def validate_nl_bsn(raw: str) -> bool:
    """Valida Burgerservicenummer (BSN) de Países Bajos mediante 11-proef oficial."""
    digits = re.sub(r"[.\s-]", "", raw.strip())
    if not digits.isdigit() or len(digits) not in (8, 9):
        return False
    padded = digits.zfill(9)
    if len(set(padded)) == 1:
        return False
    weights = (9, 8, 7, 6, 5, 4, 3, 2, -1)
    total = sum(int(padded[i]) * weights[i] for i in range(9))
    return total > 0 and (total % 11 == 0)


def validate_ca_sin(raw: str) -> bool:
    """Valida Social Insurance Number (SIN) de Canadá (9 dígitos, algoritmo de Luhn)."""
    digits = re.sub(r"[\s-]", "", raw.strip())
    if len(digits) != 9 or not digits.isdigit():
        return False
    if digits[0] in ("0", "8") or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# Longitudes oficiales ISO 13616 para IBAN
_IBAN_LENGTHS: dict[str, int] = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BY": 28, "BE": 16, "BA": 20,
    "BR": 29, "BG": 22, "CR": 22, "HR": 21, "CY": 28, "CZ": 24, "DK": 18, "DO": 28,
    "EE": 20, "FO": 18, "FI": 18, "FR": 27, "GE": 22, "DE": 22, "GI": 23, "GR": 27,
    "GL": 18, "GT": 28, "HU": 28, "IS": 26, "IQ": 23, "IE": 22, "IL": 23, "IT": 27,
    "JO": 30, "KZ": 20, "XK": 20, "KW": 30, "LV": 21, "LB": 28, "LI": 21, "LT": 20,
    "LU": 20, "MT": 31, "MR": 27, "MU": 30, "MC": 27, "MD": 24, "ME": 22, "NL": 18,
    "MK": 19, "NO": 15, "PK": 24, "PS": 29, "PL": 28, "PT": 25, "QA": 29, "RO": 24,
    "LC": 32, "SM": 27, "SA": 24, "RS": 22, "SC": 31, "SK": 24, "SI": 19, "ES": 24,
    "SE": 24, "CH": 21, "TN": 24, "TR": 26, "UA": 29, "AE": 23, "GB": 22, "VG": 24,
}


def validate_iban(raw: str) -> bool:
    """Valida IBAN internacional (ISO 13616: longitud por país + checksum Módulo 97 == 1)."""
    cleaned = re.sub(r"[\s-]", "", raw.strip()).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False
    country = cleaned[:2]
    expected_len = _IBAN_LENGTHS.get(country)
    if expected_len is None or len(cleaned) != expected_len:
        return False
    if not cleaned[2:4].isdigit() or not cleaned[4:].isalnum():
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric_parts = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        else:
            numeric_parts.append(str(ord(ch) - ord("A") + 10))
    return int("".join(numeric_parts)) % 97 == 1


# ---------------------------------------------------------------------------
# Filtros anti-ejemplos, exclusión científica y enmascaramiento total
# ---------------------------------------------------------------------------

_TRIVIAL_SSNS: frozenset[str] = frozenset({"123-45-6789", "078-05-1120", "219-09-9999"})
_EXAMPLE_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {"example.org", "example.com", "example.net", "test.local", "invalid"}
)


def is_trivial_pii_value(kind: str, raw: str) -> bool:
    """Detecta valores notoriamente ficticios o triviales (123-45-6789, 000.000.000-00, 11.111.111-1, example.org)."""
    val = raw.strip()
    k = kind.upper()
    if k == "SSN":
        if val in _TRIVIAL_SSNS:
            return True
        digits = re.sub(r"\D", "", val)
        return len(set(digits)) <= 1
    if k == "RUT":
        body = re.sub(r"[.\s]", "", val).split("-")[0]
        return len(set(body)) <= 1  # p. ej. 11.111.111-1, 22.222.222-2
    if k == "CPF":
        digits = re.sub(r"\D", "", val)
        return len(set(digits)) <= 1  # p. ej. 000.000.000-00
    if k in ("NHS", "BSN", "SIN"):
        digits = re.sub(r"\D", "", val)
        return len(set(digits)) <= 1 or digits in ("123456789", "1234567890", "0123456789")
    if k == "DNI":
        digits = re.sub(r"\D", "", val)
        return len(set(digits)) <= 1
    if k == "EMAIL":
        domain = val.lower().split("@")[-1] if "@" in val else ""
        return domain in _EXAMPLE_EMAIL_DOMAINS or domain.endswith(".example")
    if k == "PHONE":
        digits = re.sub(r"\D", "", val)
        if len(set(digits)) <= 1:
            return True
        # Rango ficticio NANP 555-0100..555-0199
        if re.search(r"\b555[\s.-]?01\d{2}\b", val):
            return True
    if k == "NAME":
        low = val.lower()
        return low in ("john doe", "jane doe", "test patient", "dummy patient", "sample patient")
    return False


def has_example_or_synthetic_context(window_text: str) -> bool:
    return bool(EXAMPLE_SYNTHETIC_RE.search(window_text))


def get_scientific_code_spans(text: str) -> list[tuple[int, int]]:
    """Retorna intervalos de códigos científicos (ORCID, NCT, ISRCTN, PMID, DOI, ISBN) para excluirlos de PII."""
    spans: list[tuple[int, int]] = []
    for pat in _SCIENTIFIC_CODE_PATTERNS:
        for m in pat.finditer(text):
            spans.append((m.start(), m.end()))
    return spans


def overlaps_any_span(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    for s, e in spans:
        if start < e and end > s:
            return True
    return False


def mask_pii_value(kind: str, raw: str) -> str:
    """Enmascara cualquier valor PII antes de incluirlo en Finding.evidence (cero PII cruda)."""
    val = raw.strip()
    k = kind.upper()
    if k == "EMAIL" and "@" in val:
        local, domain = val.split("@", 1)
        return f"{local[:1]}***@{domain[:2]}***"
    if k in ("RUT", "SSN", "CPF", "NHS", "DNI", "NIE", "CURP", "CODICE_FISCALE", "BSN", "SIN", "IBAN", "MRN"):
        if len(val) >= 4:
            return f"***{val[-3:]}"
        return "***"
    if k == "PHONE":
        digits = re.sub(r"\D", "", val)
        return f"***-***-{digits[-2:]}" if len(digits) >= 4 else "***"
    if k == "ADDRESS":
        return "[DIRECCIÓN_ENMASCARADA]"
    if k == "DATE":
        return f"{val[:4]}-**-**" if len(val) >= 4 else "****-**-**"
    if k == "NAME":
        parts = val.split()
        return " ".join(f"{p[:1]}***" for p in parts if p)
    return "***"


@dataclass(frozen=True)
class PiiDetection:
    kind: str
    label: str
    masked_value: str
    severity: str  # "CRITICO" | "ADVERTENCIA" | "INFORMATIVO"
    human_review_required: bool
    is_example_or_trivial: bool
    context_note: str


def _extract_window(text: str, start: int, end: int, radius: int = 120) -> str:
    return text[max(0, start - radius) : min(len(text), end + radius)]


def scan_cell_for_pii(col: str, val: str) -> list[PiiDetection]:
    """Escanea una celda individual de una tabla/CSV/XLSX adjunta en busca de PII global."""
    detections: list[PiiDetection] = []
    if not val or len(val) > 500:
        return detections

    sci_spans = get_scientific_code_spans(val)
    ctx_blob = f"{col}: {val}"
    is_example_ctx = has_example_or_synthetic_context(ctx_blob)

    def _add(kind: str, label: str, raw_match: str, note: str = "") -> None:
        trivial = is_trivial_pii_value(kind, raw_match) or is_example_ctx
        if trivial:
            return
        detections.append(
            PiiDetection(
                kind=kind,
                label=label,
                masked_value=mask_pii_value(kind, raw_match),
                severity="CRITICO",
                human_review_required=False,
                is_example_or_trivial=False,
                context_note=note,
            )
        )

    # 1. RUT chileno (Mod 11)
    for m in RUT_CANDIDATE_RE.finditer(val):
        if overlaps_any_span(m.start(), m.end(), sci_spans):
            continue
        if validate_chilean_rut(m.group(1)):
            _add("RUT", "RUT/RUN chileno (Módulo 11)", m.group(1))
            break

    # 2. SSN EE. UU. (validado contra rangos inválidos)
    for m in SSN_CANDIDATE_RE.finditer(val):
        if overlaps_any_span(m.start(), m.end(), sci_spans):
            continue
        if validate_us_ssn(m.group(1)):
            _add("SSN", "SSN EE. UU.", m.group(1))
            break

    # 3. NHS Number UK (Mod 11 + contexto NHS en columna o celda)
    if _NHS_CONTEXT_RE.search(ctx_blob):
        for m in NHS_CANDIDATE_RE.finditer(val):
            if overlaps_any_span(m.start(), m.end(), sci_spans):
                continue
            if validate_uk_nhs_number(m.group(1)):
                _add("NHS", "NHS Number (Reino Unido, Módulo 11)", m.group(1))
                break

    # 4. DNI/NIE España (Mod 23)
    for m in DNI_NIE_CANDIDATE_RE.finditer(val):
        if overlaps_any_span(m.start(), m.end(), sci_spans):
            continue
        if validate_es_dni_nie(m.group(1)):
            _add("DNI", "DNI/NIE (España, Módulo 23)", m.group(1))
            break

    # 5. CPF Brasil (doble Mod 11)
    cpf_hit = False
    for m in CPF_FORMATTED_RE.finditer(val):
        if validate_br_cpf(m.group(1)):
            _add("CPF", "CPF (Brasil, doble Módulo 11)", m.group(1))
            cpf_hit = True
            break
    if not cpf_hit and _CPF_CONTEXT_RE.search(ctx_blob):
        for m in CPF_RAW_RE.finditer(val):
            if validate_br_cpf(m.group(1)):
                _add("CPF", "CPF (Brasil, doble Módulo 11)", m.group(1))
                break

    # 6. CURP México (estructura estricta RENAPO)
    for m in CURP_CANDIDATE_RE.finditer(val.upper()):
        if validate_mx_curp(m.group(1)):
            _add("CURP", "CURP (México)", m.group(1))
            break

    # 7. Codice Fiscale Italia (checksum Mod 26)
    for m in CODICE_FISCALE_RE.finditer(val.upper()):
        if validate_it_codice_fiscale(m.group(1)):
            _add("CODICE_FISCALE", "Codice Fiscale (Italia)", m.group(1))
            break

    # 8. BSN Países Bajos (11-proef + contexto BSN)
    if _BSN_CONTEXT_RE.search(ctx_blob):
        for m in BSN_CANDIDATE_RE.finditer(val):
            if overlaps_any_span(m.start(), m.end(), sci_spans):
                continue
            if validate_nl_bsn(m.group(1)):
                _add("BSN", "BSN (Países Bajos, 11-proef)", m.group(1))
                break

    # 9. SIN Canadá (Luhn + contexto SIN)
    if _SIN_CONTEXT_RE.search(ctx_blob):
        for m in SIN_CANDIDATE_RE.finditer(val):
            if overlaps_any_span(m.start(), m.end(), sci_spans):
                continue
            if validate_ca_sin(m.group(1)):
                _add("SIN", "SIN (Canadá, Luhn)", m.group(1))
                break

    # 10. IBAN internacional (ISO 13616 Mod 97)
    for m in IBAN_CANDIDATE_RE.finditer(val.upper()):
        if overlaps_any_span(m.start(), m.end(), sci_spans):
            continue
        if validate_iban(m.group(1)):
            _add("IBAN", "IBAN bancario (ISO 13616 Módulo 97)", m.group(1))
            break

    # 11. Historia clínica / MRN (por columna o etiqueta)
    mrn_hit = False
    for m in MRN_LABELED_RE.finditer(val):
        code = m.group(2)
        if sum(ch.isdigit() for ch in code) >= 3:
            _add("MRN", f"Identificador de historia clínica ({m.group(1)})", code)
            mrn_hit = True
            break
    if not mrn_hit and PII_MRN_COL_RE.search(col) and sum(ch.isdigit() for ch in val) >= 3:
        if not overlaps_any_span(0, len(val), sci_spans):
            _add("MRN", f"Identificador de historia clínica en columna '{col}'", val)

    # 12. Correo electrónico
    for m in EMAIL_PII_RE.finditer(val):
        _add("EMAIL", "Correo electrónico personal", m.group(1))
        break

    # 13. Teléfono internacional (E.164 en cualquier columna, o teléfono en columna de contacto)
    phone_hit = False
    for m in PHONE_E164_RE.finditer(val):
        if overlaps_any_span(m.start(), m.end(), sci_spans):
            continue
        if len(re.sub(r"\D", "", m.group(1))) >= 8:
            _add("PHONE", "Teléfono internacional", m.group(1))
            phone_hit = True
            break
    if not phone_hit and PII_PHONE_COL_RE.search(col):
        for m in PHONE_GENERAL_RE.finditer(val):
            if overlaps_any_span(m.start(), m.end(), sci_spans):
                continue
            if len(re.sub(r"\D", "", m.group(1))) >= 7:
                _add("PHONE", f"Número telefónico en columna '{col}'", m.group(1))
                phone_hit = True
                break
        if not phone_hit:
            digits_only = re.sub(r"\D", "", val)
            if 7 <= len(digits_only) <= 15 and not overlaps_any_span(0, len(val), sci_spans):
                _add("PHONE", f"Número telefónico en columna '{col}'", val)

    # 14. Dirección postal (patrón explícito o columna address/direccion/domicilio)
    addr_hit = False
    for m in POSTAL_ADDRESS_RE.finditer(val):
        _add("ADDRESS", "Dirección postal/domiciliaria", m.group(0))
        addr_hit = True
        break
    if not addr_hit and PII_ADDRESS_COL_RE.search(col):
        if re.search(r"[A-Za-zÁÉÍÓÚáéíóúÑñ]{3,}", val) and re.search(r"\d", val):
            _add("ADDRESS", f"Dirección domiciliaria en columna '{col}'", val)

    # 15. Fechas exactas de nacimiento/ingreso
    if PII_DATE_COL_RE.search(col) and EXACT_DATE_RE.search(val):
        _add("DATE", f"Fecha exacta identificable en columna '{col}'", val)

    # 16. Columna explícita de nombre de paciente
    if (
        PII_NAME_COL_RE.search(col)
        and len(val.split()) >= 2
        and not re.match(r"^(?:ID|PAT|SUBJ|CASE)[-_]?\d+$", val, re.IGNORECASE)
    ):
        _add("NAME", f"Nombre personal en columna '{col}'", val)

    return detections


def scan_prose_sections_for_pii(
    sections: dict[str, str],
    *,
    design: str,
) -> list[tuple[str, PiiDetection]]:
    """Escanea secciones del cuerpo del manuscrito (excluyendo header, declarations y references) con conciencia de contexto."""
    results: list[tuple[str, PiiDetection]] = []
    seen_fingerprints: set[tuple[str, str, str]] = set()

    # Excluir estrictamente portada/autoría/afiliaciones, declaraciones y bibliografía
    excluded_sections = {"header", "declarations", "references"}

    for sec_name in sorted(sections.keys()):
        if sec_name in excluded_sections:
            continue
        text = sections.get(sec_name, "")
        if not text.strip():
            continue

        sci_spans = get_scientific_code_spans(text)

        def _record(
            kind: str,
            label: str,
            raw_match: str,
            start: int,
            end: int,
            *,
            severity: str,
            human_review: bool,
            require_patient_ctx: bool = False,
            exclude_institutional: bool = True,
        ) -> None:
            if overlaps_any_span(start, end, sci_spans):
                return
            window = _extract_window(text, start, end, radius=120)
            if has_example_or_synthetic_context(window) or is_trivial_pii_value(kind, raw_match):
                return
            if exclude_institutional and INSTITUTIONAL_AUTHOR_CONTEXT_RE.search(window):
                return
            if require_patient_ctx and not PATIENT_PROSE_CONTEXT_RE.search(window):
                return
            masked = mask_pii_value(kind, raw_match)
            fp = (sec_name, kind, masked)
            if fp in seen_fingerprints:
                return
            seen_fingerprints.add(fp)
            results.append(
                (
                    sec_name,
                    PiiDetection(
                        kind=kind,
                        label=label,
                        masked_value=masked,
                        severity=severity,
                        human_review_required=human_review,
                        is_example_or_trivial=False,
                        context_note=f"sección '{sec_name}'",
                    ),
                )
            )

        id_sev = "CRITICO" if design == "Reporte_de_caso" else "ADVERTENCIA"
        id_human = id_sev != "CRITICO"

        # 1. RUT/RUN chileno (Mod 11)
        for m in RUT_CANDIDATE_RE.finditer(text):
            if validate_chilean_rut(m.group(1)):
                _record("RUT", "RUT/RUN chileno (Módulo 11)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 2. SSN EE. UU.
        for m in SSN_CANDIDATE_RE.finditer(text):
            if validate_us_ssn(m.group(1)):
                _record("SSN", "SSN EE. UU.", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 3. NHS Number UK (Mod 11 + contexto NHS)
        for m in NHS_CANDIDATE_RE.finditer(text):
            win = _extract_window(text, m.start(), m.end(), radius=60)
            if _NHS_CONTEXT_RE.search(win) and validate_uk_nhs_number(m.group(1)):
                _record("NHS", "NHS Number (Reino Unido, Módulo 11)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 4. DNI/NIE España (Mod 23 + contexto DNI/NIE o paciente)
        for m in DNI_NIE_CANDIDATE_RE.finditer(text):
            win = _extract_window(text, m.start(), m.end(), radius=80)
            if (_DNI_CONTEXT_RE.search(win) or PATIENT_PROSE_CONTEXT_RE.search(win)) and validate_es_dni_nie(m.group(1)):
                _record("DNI", "DNI/NIE (España, Módulo 23)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 5. CPF Brasil (doble Mod 11)
        for m in CPF_FORMATTED_RE.finditer(text):
            if validate_br_cpf(m.group(1)):
                _record("CPF", "CPF (Brasil, doble Módulo 11)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)
        for m in CPF_RAW_RE.finditer(text):
            win = _extract_window(text, m.start(), m.end(), radius=60)
            if _CPF_CONTEXT_RE.search(win) and validate_br_cpf(m.group(1)):
                _record("CPF", "CPF (Brasil, doble Módulo 11)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 6. CURP México
        for m in CURP_CANDIDATE_RE.finditer(text):
            if validate_mx_curp(m.group(1)):
                _record("CURP", "CURP (México)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 7. Codice Fiscale Italia
        for m in CODICE_FISCALE_RE.finditer(text):
            if validate_it_codice_fiscale(m.group(1)):
                _record("CODICE_FISCALE", "Codice Fiscale (Italia)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 8. BSN Países Bajos (11-proef + contexto BSN)
        for m in BSN_CANDIDATE_RE.finditer(text):
            win = _extract_window(text, m.start(), m.end(), radius=60)
            if _BSN_CONTEXT_RE.search(win) and validate_nl_bsn(m.group(1)):
                _record("BSN", "BSN (Países Bajos, 11-proef)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 9. SIN Canadá (Luhn + contexto SIN)
        for m in SIN_CANDIDATE_RE.finditer(text):
            win = _extract_window(text, m.start(), m.end(), radius=60)
            if _SIN_CONTEXT_RE.search(win) and validate_ca_sin(m.group(1)):
                _record("SIN", "SIN (Canadá, Luhn)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 10. IBAN internacional (Mod 97)
        for m in IBAN_CANDIDATE_RE.finditer(text):
            if validate_iban(m.group(1)):
                _record("IBAN", "IBAN bancario (ISO 13616 Módulo 97)", m.group(1), m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 11. Historia clínica / MRN
        for m in MRN_LABELED_RE.finditer(text):
            code = m.group(2)
            if sum(ch.isdigit() for ch in code) >= 3:
                _record("MRN", f"Identificador de historia clínica ({m.group(1)})", code, m.start(), m.end(), severity=id_sev, human_review=id_human, exclude_institutional=False)

        # 12. Correo electrónico en prosa (solo con contexto explícito de paciente y sin contexto institucional/ética)
        for m in EMAIL_PII_RE.finditer(text):
            _record(
                "EMAIL",
                "Correo electrónico en contexto de paciente/participante",
                m.group(1),
                m.start(),
                m.end(),
                severity="ADVERTENCIA",
                human_review=True,
                require_patient_ctx=True,
                exclude_institutional=True,
            )

        # 13. Teléfono en prosa (solo con contexto explícito de paciente y sin contexto institucional/ética)
        for m in PHONE_E164_RE.finditer(text):
            if len(re.sub(r"\D", "", m.group(1))) >= 8:
                _record(
                    "PHONE",
                    "Teléfono personal en contexto de paciente/participante",
                    m.group(1),
                    m.start(),
                    m.end(),
                    severity="ADVERTENCIA",
                    human_review=True,
                    require_patient_ctx=True,
                    exclude_institutional=True,
                )
        for m in PHONE_GENERAL_RE.finditer(text):
            if len(re.sub(r"\D", "", m.group(1))) >= 7:
                _record(
                    "PHONE",
                    "Teléfono personal en contexto de paciente/participante",
                    m.group(1),
                    m.start(),
                    m.end(),
                    severity="ADVERTENCIA",
                    human_review=True,
                    require_patient_ctx=True,
                    exclude_institutional=True,
                )

        # 14. Dirección domiciliaria en prosa (solo con contexto explícito de paciente y sin contexto institucional/ética)
        for m in POSTAL_ADDRESS_RE.finditer(text):
            _record(
                "ADDRESS",
                "Dirección domiciliaria en contexto de paciente/participante",
                m.group(0),
                m.start(),
                m.end(),
                severity="ADVERTENCIA",
                human_review=True,
                require_patient_ctx=True,
                exclude_institutional=True,
            )

    return results
