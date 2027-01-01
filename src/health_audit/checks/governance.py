"""Familia 1 — Gobernanza, ética, rigor metodológico, ceguera e identidad (ING-01..11)."""

from __future__ import annotations

import datetime
import json
import re
from difflib import SequenceMatcher
from typing import Any

from health_audit.ingest.anonymizer import (
    IsolatedIdentityLane,
    extract_surname_tokens,
    strip_diacritics,
)
from health_audit.ingest.loader import LoadedPackage
from health_audit.ingest.security import SafeHttpClient, SecurityError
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


# ---------------------------------------------------------------------------
# Validadores criptográficos / aritméticos reales (ORCID ISO 7064, RUT Mod 11)
# ---------------------------------------------------------------------------

def validate_orcid_checksum(orcid: str) -> bool:
    """Valida formato 0000-0000-0000-000X y dígito verificador ISO 7064 Mod 11-2."""
    cleaned = orcid.strip().upper()
    if not re.match(r"^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$", cleaned):
        return False
    digits = cleaned.replace("-", "")
    total = 0
    for ch in digits[:15]:
        total = (total + int(ch)) * 2
    remainder = total % 11
    result = (12 - remainder) % 11
    expected = "X" if result == 10 else str(result)
    return digits[15] == expected


def validate_chilean_rut(rut: str) -> bool:
    """Valida RUT chileno mediante algoritmo oficial Módulo 11."""
    cleaned = rut.strip().upper().replace(".", "").replace(" ", "")
    m = re.match(r"^(\d{6,8})-([\dK])$", cleaned)
    if not m:
        return False
    body, dv = m.group(1), m.group(2)
    factors = [2, 3, 4, 5, 6, 7]
    acc = 0
    for idx, ch in enumerate(reversed(body)):
        acc += int(ch) * factors[idx % len(factors)]
    rem = 11 - (acc % 11)
    if rem == 11:
        expected = "0"
    elif rem == 10:
        expected = "K"
    else:
        expected = str(rem)
    return dv == expected


def mask_pii_value(kind: str, raw: str) -> str:
    """Enmascara cualquier valor PII antes de incluirlo en Finding.evidence (ING-06)."""
    s = raw.strip()
    if kind == "RUT":
        digits = re.sub(r"[^0-9Kk]", "", s)
        prefix = digits[:2] if len(digits) >= 2 else "**"
        return f"{prefix}.***.***-*"
    if kind == "EMAIL":
        parts = s.split("@")
        if len(parts) == 2:
            dom_parts = parts[1].split(".")
            tld = dom_parts[-1] if dom_parts else "***"
            return f"{parts[0][:1]}***@***.{tld}"
        return "***@***.***"
    if kind in ("SSN", "PHONE", "DATE"):
        return f"{s[:2]}***{s[-2:]}" if len(s) >= 4 else "****"
    return f"{s[:1]}***"


def _name_similarity(a: str, b: str) -> float:
    na = strip_diacritics(a).lower().strip()
    nb = strip_diacritics(b).lower().strip()
    if not na or not nb:
        return 0.0
    return SequenceMatcher(None, na, nb).ratio()


def compare_orcid_identity(
    manuscript_name: str,
    orcid_payload: dict[str, Any],
) -> tuple[str, float, list[str]]:
    """Compara nombre del manuscrito contra registro ORCID v3.0 / OpenAlex con soporte hispano e iniciales.

    Retorna (status, best_similarity, candidate_names) donde status in {'MATCH', 'MISMATCH', 'PRIVATE'}.
    """
    candidates: list[str] = []

    # Formato ORCID Public API v3.0
    person = orcid_payload.get("person", {}) if isinstance(orcid_payload, dict) else {}
    name_block = person.get("name") if isinstance(person, dict) else None
    if isinstance(name_block, dict):
        vis = str(name_block.get("visibility", "public")).lower()
        given = ((name_block.get("given-names") or {}).get("value") or "").strip()
        family = ((name_block.get("family-name") or {}).get("value") or "").strip()
        credit = ((name_block.get("credit-name") or {}).get("value") or "").strip()
        full = " ".join(p for p in (given, family) if p).strip()
        if full:
            candidates.append(full)
        if credit:
            candidates.append(credit)
        if vis == "private" and not candidates:
            return "PRIVATE", 0.0, []

    other_names_block = person.get("other-names", {}) if isinstance(person, dict) else {}
    if isinstance(other_names_block, dict):
        for entry in other_names_block.get("other-name", []) or []:
            val = (entry.get("content") or "").strip() if isinstance(entry, dict) else ""
            if val:
                candidates.append(val)

    # Formato OpenAlex Authors (fallback)
    if not candidates and isinstance(orcid_payload, dict):
        disp = (orcid_payload.get("display_name") or "").strip()
        if disp:
            candidates.append(disp)
        for alt in orcid_payload.get("display_name_alternatives", []) or []:
            if isinstance(alt, str) and alt.strip():
                candidates.append(alt.strip())

    if not candidates:
        return "PRIVATE", 0.0, []

    if not manuscript_name.strip():
        return "MATCH", 1.0, candidates

    ms_surnames = set(extract_surname_tokens(manuscript_name))
    ms_all_tokens = {
        tok
        for tok in re.findall(r"[a-z]+", strip_diacritics(manuscript_name).lower())
        if len(tok) > 1
    }

    best_sim = 0.0
    max_surname_overlap = 0
    for cand in candidates:
        sim = _name_similarity(manuscript_name, cand)
        if sim > best_sim:
            best_sim = sim
        cand_surnames = set(extract_surname_tokens(cand))
        cand_all_tokens = {
            tok
            for tok in re.findall(r"[a-z]+", strip_diacritics(cand).lower())
            if len(tok) > 1
        }
        overlap = len(ms_surnames & cand_surnames) + len(ms_surnames & cand_all_tokens)
        if overlap > max_surname_overlap:
            max_surname_overlap = overlap
        # Coincidencia por iniciales + apellido compartido (ej. "A. B. Salinas" vs "Aron Benjamín Salinas Pérez")
        if ms_surnames & cand_all_tokens and (ms_all_tokens & cand_all_tokens):
            return "MATCH", max(best_sim, 0.85), candidates

    if max_surname_overlap > 0:
        return "MATCH", best_sim, candidates
    if best_sim >= 0.50:
        return "MATCH", best_sim, candidates
    return "MISMATCH", best_sim, candidates


# ---------------------------------------------------------------------------
# ING-01: Clasificación determinística de diseño (7 diseños + INCIERTO)
# ---------------------------------------------------------------------------

_DESIGN_SIGNALS: dict[str, list[tuple[re.Pattern[str], int]]] = {
    "RS_Metaanalisis": [
        (re.compile(r"\b(?:systematic\s+review|revisi[oó]n\s+sistem[aá]tica)\b", re.IGNORECASE), 5),
        (re.compile(r"\b(?:meta-?analysis|meta-?an[aá]lisis)\b", re.IGNORECASE), 5),
        (re.compile(r"\b(?:PRISMA|PROSPERO|CRD420\d+|forest\s+plot|funnel\s+plot)\b", re.IGNORECASE), 4),
    ],
    "ECA": [
        (re.compile(r"\b(?:randomized\s+controlled\s+trial|randomised\s+controlled\s+trial|ensayo\s+cl[ií]nico\s+aleatorizado)\b", re.IGNORECASE), 6),
        (re.compile(r"\b(?:double-?blind|doble\s+ciego|placebo-?controlled|controlado\s+con\s+placebo)\b", re.IGNORECASE), 4),
        (re.compile(r"\b(?:CONSORT|allocation\s+concealment|ocultamiento\s+de\s+la\s+asignaci[oó]n|NCT\d{8})\b", re.IGNORECASE), 3),
    ],
    "Reporte_de_caso": [
        (re.compile(r"\b(?:case\s+report|reporte\s+de\s+caso|caso\s+cl[ií]nico|case\s+series|serie\s+de\s+casos)\b", re.IGNORECASE), 6),
        (re.compile(r"\b(?:CARE\s+guidelines?|gu[ií]as?\s+CARE|timeline\s+of\s+the\s+case)\b", re.IGNORECASE), 4),
        (re.compile(r"\b(?:a\s+\d{1,2}-year-old\s+(?:man|woman|male|female|patient)|paciente\s+(?:masculino|femenino|de)\s+\d{1,2}\s+a[nñ]os)\b", re.IGNORECASE), 3),
    ],
    "Revision_narrativa": [
        (re.compile(r"\b(?:narrative\s+review|revisi[oó]n\s+narrativa|scoping\s+narrative|state-of-the-art\s+review)\b", re.IGNORECASE), 7),
        (re.compile(r"\b(?:literature\s+(?:review|overview)|institutional\s+review|review\s+article|revisi[oó]n\s+de\s+la\s+literatura|art[ií]culo\s+de\s+revisi[oó]n)\b", re.IGNORECASE), 7),
        (re.compile(r"(?:^|\n)\s*REVIEW\s*(?:\n|$)"), 6),
        (re.compile(r"\b(?:SANRA)\b", re.IGNORECASE), 4),
    ],
    "Cualitativo": [
        (re.compile(r"\b(?:qualitative\s+study|estudio\s+cualitativo|phenomenological|fenomenol[oó]gic|grounded\s+theory|teor[ií]a\s+fundamentada)\b", re.IGNORECASE), 6),
        (re.compile(r"\b(?:semi-?structured\s+interviews?|entrevistas?\s+semiestructuradas?|focus\s+groups?|grupos?\s+focales?|thematic\s+analysis|an[aá]lisis\s+tem[aá]tico|data\s+saturation|saturaci[oó]n\s+te[oó]rica)\b", re.IGNORECASE), 4),
    ],
    "Laboratorio": [
        (re.compile(r"\b(?:in\s+vitro|western\s+blot|cell\s+line|l[ií]nea\s+celular|HeLa|HEK293|RT-?PCR|flow\s+cytometry|citometr[ií]a\s+de\s+flujo)\b", re.IGNORECASE), 5),
        (re.compile(r"\b(?:murine\s+model|modelo\s+murino|xenograft|microscopy|microscop[ií]a)\b", re.IGNORECASE), 3),
    ],
    "Observacional": [
        (re.compile(r"\b(?:cohort\s+study|estudio\s+de\s+cohorte|cross-?sectional|transversal|case-?control|casos\s+y\s+controles|observational\s+study|estudio\s+observacional)\b", re.IGNORECASE), 5),
        (re.compile(r"\b(?:STROBE|retrospective\s+cohort|cohorte\s+retrospectiva|prospective\s+cohort)\b", re.IGNORECASE), 4),
    ],
    "Guia_clinica_consenso": [
        (re.compile(r"\b(?:clinical\s+practice\s+guidelines?|consensus\s+guidelines?|international\s+consensus|gu[ií]a(?:s)?\s+de\s+pr[aá]ctica\s+cl[ií]nica|gu[ií]a\s+cl[ií]nica|consenso\s+internacional)\b", re.IGNORECASE), 9),
        (re.compile(r"\b(?:ESMO\s+Clinical\s+Practice|ASCO\s+Guideline|NCCN\s+Guidelines?|GRADE\s+recommendations?|AGREE\s+II)\b", re.IGNORECASE), 7),
        (re.compile(r"\b(?:levels?\s+of\s+evidence|grades?\s+of\s+recommendation|niveles?\s+de\s+evidencia|grados?\s+de\s+recomendaci[oó]n)\b", re.IGNORECASE), 5),
    ],
}

_RS_METHOD_EVIDENCE_RE = re.compile(
    r"\b(?:PRISMA|PROSPERO|CRD420\d+|forest\s+plot|funnel\s+plot|risk\s+of\s+bias|riesgo\s+de\s+sesgo|"
    r"we\s+(?:conducted|performed)\s+a\s+systematic\s+review|this\s+systematic\s+review|esta\s+revisi[oó]n\s+sistem[aá]tica)\b",
    re.IGNORECASE,
)


def classify_study_design(text: str, sections: dict[str, str]) -> tuple[str, dict[str, int]]:
    """Clasifica el diseño del manuscrito (ING-01) dando mayor peso a título/resumen/métodos."""
    header_text = sections.get("header", "")[:1200]
    priority_text = "\n".join(
        [
            header_text,
            sections.get("abstract", "")[:2500],
            sections.get("methods", "")[:3000],
        ]
    )
    if not priority_text.strip():
        priority_text = text[:6000]

    scores: dict[str, int] = {k: 0 for k in sorted(_DESIGN_SIGNALS.keys())}
    for design, rules in sorted(_DESIGN_SIGNALS.items()):
        for pattern, weight in rules:
            if pattern.search(priority_text):
                scores[design] += weight * 2
            elif pattern.search(text):
                # Evitar que mencionar un meta-análisis o RS previa en la Discusión reclasifique un estudio primario/narrativo
                scores[design] += 1 if design == "RS_Metaanalisis" else weight

    # Si RS_Metaanalisis no tiene señales estructurales propias (PRISMA/PROSPERO/forest plot/título explícito)
    # y el manuscrito se declara revisión narrativa/literatura/REVIEW en el encabezado, priorizar Revision_narrativa.
    rs_in_header = bool(
        re.search(r"\b(?:systematic\s+review|revisi[oó]n\s+sistem[aá]tica|meta-?analysis|meta-?an[aá]lisis)\b", header_text, re.IGNORECASE)
    )
    has_rs_method = bool(_RS_METHOD_EVIDENCE_RE.search(text))
    if scores["RS_Metaanalisis"] > 0 and not rs_in_header and not has_rs_method:
        scores["RS_Metaanalisis"] = min(scores["RS_Metaanalisis"], 4)

    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    top_design, top_score = ranked[0]
    if top_score < 4:
        return "INCIERTO", scores
    return top_design, scores


def is_rule_applicable(design: str, rule_group: str, config: dict[str, Any]) -> str:
    """Devuelve 'OBL', 'OPC' o 'NA' según la matriz de aplicabilidad de default_thresholds.yaml."""
    matrix = config.get("applicability_matrix", {})
    if design not in matrix:
        return "OPC"
    return str(matrix[design].get(rule_group, "OPC"))


# ---------------------------------------------------------------------------
# Reglas ING-01..11
# ---------------------------------------------------------------------------

_DATE_PATTERNS = [
    re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b"),
    re.compile(r"\b(\d{2})/(\d{2})/(\d{4})\b"),
]


def _parse_date_from_snippet(snippet: str) -> datetime.date | None:
    m1 = _DATE_PATTERNS[0].search(snippet)
    if m1:
        try:
            return datetime.date(int(m1.group(1)), int(m1.group(2)), int(m1.group(3)))
        except ValueError:
            pass
    m2 = _DATE_PATTERNS[1].search(snippet)
    if m2:
        try:
            return datetime.date(int(m2.group(3)), int(m2.group(2)), int(m2.group(1)))
        except ValueError:
            pass
    # Año y mes en formato YYYY-MM
    m3 = re.search(r"\b(20\d{2}|19\d{2})-(0[1-9]|1[0-2])\b", snippet)
    if m3:
        return datetime.date(int(m3.group(1)), int(m3.group(2)), 1)
    return None


def run_governance_checks(
    *,
    pkg: LoadedPackage,
    anonymized_text: str,
    anonymized_sections: dict[str, str],
    identity_lane: IsolatedIdentityLane,
    redactions_count: int,
    config: dict[str, Any],
    http_client: SafeHttpClient,
) -> tuple[str, list[Finding], list[str], list[str], list[str], list[RuleNotVerified]]:
    """Ejecuta ING-01..11 devolviendo (design, findings, executed, passed, not_applicable, not_verified)."""
    findings: list[Finding] = []
    executed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    not_verified: list[RuleNotVerified] = []

    if pkg.is_scanned_pdf:
        for rid in [
            "ING-01", "ING-02", "ING-03", "ING-04a", "ING-04b",
            "ING-05", "ING-07", "ING-08", "ING-09", "ING-10", "ING-11",
        ]:
            not_verified.append(
                RuleNotVerified(
                    rule_id=rid,
                    reason_code="PDF_SIN_CAPA_TEXTO_OCR_REQUERIDO",
                    detail=f"Densidad promedio {pkg.avg_chars_per_page:.1f} car./pág. (< umbral OCR).",
                )
            )
        return "INCIERTO", findings, executed, passed, not_applicable, not_verified

    # ING-01: Clasificación de diseño
    executed.append("ING-01")
    design, design_scores = classify_study_design(anonymized_text, anonymized_sections)
    findings.append(
        make_finding(
            rule_id="ING-01",
            family=FamilyCode.ING.value,
            layer="Capa 1",
            certainty=Certainty.DET.value,
            maturity=Maturity.STABLE.value,
            severity=Severity.INFORMATIVO.value,
            pattern_class=PatternClass.NEUTRO_INFORMATIVO.value,
            location=pkg.manuscript_name,
            evidence=f"Diseño clasificado: {design} (puntajes determinísticos: {design_scores}).",
            normalized_target=f"{pkg.manuscript_name}:design",
            evidence_fingerprint=design,
        )
    )
    if design == "INCIERTO":
        not_verified.append(
            RuleNotVerified(
                rule_id="ING-01",
                reason_code="DISENO_INCIERTO_ABSTENCION",
                detail="No se superó el umbral de señales de diseño; reglas dependientes del diseño aplican abstención segura.",
            )
        )
    else:
        passed.append("ING-01")

    # ING-02: Confirmación de anonimización previa y carril aislado
    executed.append("ING-02")
    findings.append(
        make_finding(
            rule_id="ING-02",
            family=FamilyCode.ING.value,
            layer="Capa 1",
            certainty=Certainty.DET.value,
            maturity=Maturity.STABLE.value,
            severity=Severity.INFORMATIVO.value,
            pattern_class=PatternClass.NEUTRO_INFORMATIVO.value,
            location=pkg.manuscript_name,
            evidence=(
                f"Anonimización previa completada ({redactions_count} bloques/campos redactados); "
                f"carril aislado con {len(identity_lane.authors)} autor(es) y {len(identity_lane.orcids_found)} ORCID(s)."
            ),
            normalized_target=f"{pkg.manuscript_name}:anonymization",
            evidence_fingerprint=f"redactions={redactions_count}",
        )
    )
    passed.append("ING-02")

    # ING-03: Comité de ética y consentimiento informado
    app_ing03 = is_rule_applicable(design, "ING-03", config)
    if app_ing03 == "NA":
        not_applicable.append("ING-03")
    elif design == "INCIERTO":
        not_verified.append(
            RuleNotVerified("ING-03", "DISENO_INCIERTO_ABSTENCION", "Requiere diseño confirmado.")
        )
    else:
        body_before_refs = re.split(
            r"\n\s*(?:#+\s*)?(?:references|referencias|bibliograf[ií]a)\s*\n",
            anonymized_text,
            maxsplit=1,
            flags=re.IGNORECASE,
        )[0]
        methods_text = anonymized_sections.get("methods", "").strip()
        ethics_trigger_scope = methods_text if len(methods_text) >= 100 else body_before_refs
        needs_ethics = app_ing03 == "OBL" or (
            app_ing03 == "OPC"
            and bool(
                re.search(
                    r"\b(?:human\s+tissue|tejido\s+humano|biops|mice|mouse|rats?|murine|xenograft|ratones|ratas|animal\s+(?:model|procedures?|experiments?)|IACUC)\b",
                    ethics_trigger_scope,
                    re.IGNORECASE,
                )
            )
        )
        if not needs_ethics:
            not_applicable.append("ING-03")
        else:
            executed.append("ING-03")
            has_ethics = bool(
                re.search(
                    r"\b(?:ethics\s+committee|ethical\s+committee|institutional\s+review\s+board|\bIRB\b|"
                    r"institutional\s+animal\s+care\s+and\s+use\s+committee|\bIACUC\b|animal\s+ethics|"
                    r"animal\s+welfare|ethical\s+approval|ethics\s+approval|ethics\s+statement|ethical\s+review|"
                    r"approved\s+by\s+(?:the\s+)?[A-Za-z0-9\s,\-]{0,45}(?:animal|ethics|ethical|institutional|review|committee|board|commission|authority)|"
                    r"exempt\s+from\s+(?:ethical|ethics|IRB)\s+(?:approval|review)|no\s+ethical\s+approval\s+(?:was|is)\s+required|"
                    r"ARRIVE\s+guidelines?|CICUAL|CEEA|comit[eé]\s+de\s+[eé]tica(?:\s+animal)?|"
                    r"aprobaci[oó]n\s+[eé]tica|protocolo\s+[eé]tico|Helsinki)\b",
                    anonymized_text,
                    re.IGNORECASE,
                )
            )
            has_consent = bool(
                re.search(
                    r"\b(?:informed\s+consent|consentimiento\s+informado|waiver\s+of\s+consent|"
                    r"exenci[oó]n\s+de\s+consentimiento|written\s+consent|verbal\s+consent|"
                    r"consent\s+was\s+(?:obtained|provided|waived)|provided\s+(?:written\s+)?consent|"
                    r"waived\s+(?:the\s+)?(?:need|requirement)\s+for\s+(?:informed\s+)?consent|"
                    r"(?:participants?|patients?|subjects?)\s+(?:were\s+)?consented|consented\s+to\s+participate)\b",
                    anonymized_text,
                    re.IGNORECASE,
                )
            )
            is_animal_or_invitro_only = (
                design == "Laboratorio"
                and bool(
                    re.search(
                        r"\b(?:mice|mouse|rats?|murine|ratones|ratas|animal\s+(?:model|experiments?|procedures?|welfare|ethics)|"
                        r"IACUC|in\s+vitro|cell\s+lines?|xenograft|transgenic)\b",
                        ethics_trigger_scope,
                        re.IGNORECASE,
                    )
                )
                and not bool(
                    re.search(
                        r"\b(?:patients?\s+were\s+(?:enrolled|recruited|included|consented)|"
                        r"human\s+(?:participants?|subjects?|volunteers?)\s+were\s+(?:enrolled|recruited|included|consented)|"
                        r"written\s+informed\s+consent\s+was\s+obtained|"
                        r"pacientes\s+fueron\s+(?:incluidos|reclutados|evaluados)|"
                        r"this\s+(?:randomized\s+)?clinical\s+trial)\b",
                        body_before_refs,
                        re.IGNORECASE,
                    )
                )
            )
            if not has_ethics and design != "Reporte_de_caso":
                findings.append(
                    make_finding(
                        rule_id="ING-03",
                        family=FamilyCode.ING.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence="No se localizó declaración de comité de ética / IRB / IACUC ni número de aprobación ética en un diseño que lo exige.",
                        normalized_target=f"{pkg.manuscript_name}:ethics_missing",
                        evidence_fingerprint="missing_ethics_committee",
                    )
                )
            elif not has_consent and not is_animal_or_invitro_only:
                findings.append(
                    make_finding(
                        rule_id="ING-03",
                        family=FamilyCode.ING.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence="No se localizó declaración de consentimiento informado (o exención ética explícita).",
                        normalized_target=f"{pkg.manuscript_name}:consent_missing",
                        evidence_fingerprint="missing_informed_consent",
                    )
                )
            else:
                passed.append("ING-03")

    # ING-04a y ING-04b: Prerregistro y cambio de desenlace
    app_ing04 = is_rule_applicable(design, "ING-04a", config)
    if app_ing04 == "NA":
        not_applicable.extend(["ING-04a", "ING-04b"])
    else:
        executed.append("ING-04a")
        nct_ids = sorted(set(re.findall(r"\bNCT\d{8}\b", anonymized_text, re.IGNORECASE)))
        prospero_ids = sorted(set(re.findall(r"\bCRD420\d{7,10}\b", anonymized_text, re.IGNORECASE)))
        isrctn_ids = sorted(set(re.findall(r"\bISRCTN\d{8}\b", anonymized_text, re.IGNORECASE)))
        osf_ids = sorted(set(re.findall(r"osf\.io/([a-z0-9]{5,10})", anonymized_text, re.IGNORECASE)))

        has_any_reg = bool(nct_ids or prospero_ids or isrctn_ids or osf_ids)
        if not has_any_reg:
            if app_ing04 == "OBL":
                findings.append(
                    make_finding(
                        rule_id="ING-04a",
                        family=FamilyCode.ING.value,
                        layer="Capas 1-3",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence=f"No se encontró identificador de prerregistro (ClinicalTrials.gov, PROSPERO, ISRCTN u OSF) requerido para diseño {design}.",
                        normalized_target=f"{pkg.manuscript_name}:preregistration_missing",
                        evidence_fingerprint=f"missing_prereg:{design}",
                    )
                )
            else:
                passed.append("ING-04a")
            not_verified.append(
                RuleNotVerified("ING-04b", "SIN_PRERREGISTRO_PARA_CONTRASTE", "No existe identificador de prerregistro para comparar desenlace primario.")
            )
        else:
            reg_issue = False
            if prospero_ids and http_client.online:
                not_verified.append(
                    RuleNotVerified(
                        "ING-04a",
                        "PROSPERO_SIN_API_PUBLICA",
                        f"Sintaxis PROSPERO válida offline ({', '.join(prospero_ids)}); verificación remota omitida porque PROSPERO no ofrece API REST pública estable.",
                    )
                )
            if http_client.online:
                for nct in nct_ids:
                    try:
                        resp = http_client.get(f"https://clinicaltrials.gov/api/v2/studies/{nct.upper()}", tier=1)
                        if resp.status_code == 404:
                            reg_issue = True
                            findings.append(
                                make_finding(
                                    rule_id="ING-04a",
                                    family=FamilyCode.ING.value,
                                    layer="Capas 1-3",
                                    certainty=Certainty.DET.value,
                                    maturity=Maturity.STABLE.value,
                                    severity=Severity.ADVERTENCIA.value,
                                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                                    location=pkg.manuscript_name,
                                    evidence=f"El identificador {nct.upper()} devolvió HTTP 404 en ClinicalTrials.gov v2.",
                                    normalized_target=f"{pkg.manuscript_name}:nct:{nct.upper()}",
                                    evidence_fingerprint=f"404:{nct.upper()}",
                                )
                            )
                        elif resp.status_code == 200:
                            # ING-04b: contraste de desenlace primario (EXPERIMENTAL)
                            executed.append("ING-04b")
                            ct_data = json.loads(resp.body.decode("utf-8"))
                            outcomes = (
                                ct_data.get("protocolSection", {})
                                .get("outcomesModule", {})
                                .get("primaryOutcomes", [])
                            )
                            if outcomes:
                                primary_measure = str(outcomes[0].get("measure", "")).strip()
                                generic_stops = {
                                    "change", "changes", "from", "baseline", "mean", "score", "scores",
                                    "level", "levels", "rate", "rates", "number", "percentage", "overall",
                                    "cambio", "desde", "basal", "media", "puntaje", "nivel", "tasa",
                                }
                                key_terms = [
                                    t
                                    for t in re.findall(r"[a-z0-9]{3,}", strip_diacritics(primary_measure).lower())
                                    if t not in generic_stops and not t.isdigit()
                                ]
                                norm_ms = strip_diacritics(anonymized_text).lower()
                                overlap = sum(1 for t in key_terms if t in norm_ms)
                                if key_terms and (overlap / len(key_terms)) < 0.35:
                                    findings.append(
                                        make_finding(
                                            rule_id="ING-04b",
                                            family=FamilyCode.ING.value,
                                            layer="Capas 1 y 3",
                                            certainty=Certainty.HEUR.value,
                                            maturity=Maturity.EXPERIMENTAL.value,
                                            severity=Severity.ADVERTENCIA.value,
                                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                                            location=pkg.manuscript_name,
                                            evidence=(
                                                f"Posible cambio de desenlace primario frente a {nct.upper()}: "
                                                f"prerregistro declara '{primary_measure[:120]}' con baja coincidencia léxica en el manuscrito."
                                            ),
                                            normalized_target=f"{pkg.manuscript_name}:outcome_switch:{nct.upper()}",
                                            evidence_fingerprint=primary_measure[:80],
                                            human_review_required=True,
                                        )
                                    )
                                else:
                                    passed.append("ING-04b")
                    except (SecurityError, Exception) as exc:
                        not_verified.append(
                            RuleNotVerified("ING-04a", "ERROR_RED_CLINICALTRIALS", f"No se pudo verificar {nct}: {exc}")
                        )
            else:
                not_verified.append(
                    RuleNotVerified("ING-04b", "MODO_OFFLINE", "Comparación de desenlace primario contra registro requiere --online.")
                )
            if not reg_issue:
                passed.append("ING-04a")

    # ING-05: Disponibilidad de datos, código y suplementos referenciados ausentes
    executed.append("ING-05")
    ing05_failed = False
    upon_request = re.search(
        r"\b(?:available\s+(?:from\s+the\s+corresponding\s+author\s+)?upon\s+(?:reasonable\s+)?request|disponibles?\s+(?:previa|bajo)\s+solicitud(?:\s+razonable)?)\b",
        anonymized_text,
        re.IGNORECASE,
    )
    has_repo_link = bool(
        re.search(
            r"(?:zenodo\.org|osf\.io|figshare\.com|github\.com|dryad|dataverse|10\.5281/zenodo|10\.17605/OSF|10\.6084/m9\.figshare)",
            anonymized_text,
            re.IGNORECASE,
        )
    )
    if upon_request and not has_repo_link:
        ing05_failed = True
        findings.append(
            make_finding(
                rule_id="ING-05",
                family=FamilyCode.ING.value,
                layer="Capas 1-2",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=pkg.manuscript_name,
                evidence=f"Disponibilidad de datos restringida ('{upon_request.group(0)}') sin enlace ni DOI de repositorio abierto.",
                normalized_target=f"{pkg.manuscript_name}:data_upon_request",
                evidence_fingerprint=upon_request.group(0),
            )
        )

    # Detección de suplementos/anexos referenciados en texto pero ausentes en --input ni con DOI/repositorio
    supp_mentions = sorted(
        set(
            m.group(0).strip()
            for m in re.finditer(
                r"\b(?:Supplementary\s+(?:Table|Figure|File|Material|Appendix|Data)\s*(?:S?\d+)?|"
                r"(?:Tabla|Figura|Archivo|Material)\s+Suplementari[oa]\s*(?:S?\d+)?|"
                r"Anexo\s+(?:S?\d+|[A-Z]\b))\b",
                anonymized_text,
                re.IGNORECASE,
            )
        )
    )
    if supp_mentions and not pkg.supplementary_files and not has_repo_link:
        ing05_failed = True
        mentions_str = ", ".join(supp_mentions[:5])
        findings.append(
            make_finding(
                rule_id="ING-05",
                family=FamilyCode.ING.value,
                layer="Capas 1-2",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=pkg.manuscript_name,
                evidence=(
                    f"Suplementos referenciados ausentes: el manuscrito menciona [{mentions_str}] "
                    "pero no se adjuntaron archivos suplementarios en --input ni existe DOI/enlace a repositorio."
                ),
                normalized_target=f"{pkg.manuscript_name}:missing_supplements",
                evidence_fingerprint=mentions_str,
            )
        )
    if not ing05_failed:
        passed.append("ING-05")

    # ING-06: Auditoría de anonimización en microdatos clínicos (RUT Mod-11, SSN, emails, teléfonos, fechas exactas)
    app_ing06 = is_rule_applicable(design, "ING-06", config)
    if app_ing06 == "NA" and not pkg.tabular_datasets:
        not_applicable.append("ING-06")
    else:
        executed.append("ING-06")
        pii_hits = _scan_pii_in_datasets_and_case(pkg, design, anonymized_text)
        for hit in pii_hits:
            findings.append(hit)
        if not pii_hits:
            passed.append("ING-06")

    # ING-07: Financiamiento, conflictos de interés y roles CRediT
    executed.append("ING-07")
    has_funding = bool(
        re.search(
            r"\b(?:funding|financiamiento|financiaci[oó]n|grant\s+number|no\s+external\s+funding|sin\s+financiamiento)\b",
            anonymized_text,
            re.IGNORECASE,
        )
    )
    has_coi = bool(
        re.search(
            r"(?:\b(?:conflict(?:s)?\s+of\s+interest|competing\s+interest|declaration\s+of\s+interests?|"
            r"financial\s+disclosures?|author\s+disclosures?|disclosure\s+of\s+(?:potential\s+)?(?:conflicts|interests)|"
            r"conflicto(?:s)?\s+de\s+inter[eé]s(?:es)?|declaraci[oó]n\s+de\s+intereses)\b|"
            r"(?:^|\n)\s*(?:#+\s*)?DISCLOSURES?\s*(?:\n|$))",
            anonymized_text,
            re.IGNORECASE,
        )
    )
    if not has_funding or not has_coi:
        missing_parts = []
        if not has_funding:
            missing_parts.append("financiamiento")
        if not has_coi:
            missing_parts.append("conflictos de interés")
        findings.append(
            make_finding(
                rule_id="ING-07",
                family=FamilyCode.ING.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=pkg.manuscript_name,
                evidence=f"Declaración obligatoria ausente en el manuscrito: {', '.join(missing_parts)}.",
                normalized_target=f"{pkg.manuscript_name}:ing07_missing",
                evidence_fingerprint=",".join(missing_parts),
            )
        )
    else:
        passed.append("ING-07")

    # ING-08: Declaración explícita de uso de IA generativa
    executed.append("ING-08")
    has_ai_decl = bool(
        re.search(
            r"\b(?:generative\s+AI|artificial\s+intelligence|inteligencia\s+artificial|large\s+language\s+model|\bLLM\b|no\s+se\s+utiliz[oó]\s+IA|no\s+AI\s+tools?)\b",
            anonymized_text,
            re.IGNORECASE,
        )
    )
    if not has_ai_decl:
        findings.append(
            make_finding(
                rule_id="ING-08",
                family=FamilyCode.ING.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=pkg.manuscript_name,
                evidence="No se localizó declaración explícita sobre uso (o no uso) de herramientas de IA generativa.",
                normalized_target=f"{pkg.manuscript_name}:ai_disclosure_missing",
                evidence_fingerprint="missing_ai_disclosure",
            )
        )
    else:
        passed.append("ING-08")

    # ING-09: Doble revisión ciega / acuerdo inter-evaluador o cegamiento/ocultamiento en ECA
    app_ing09 = is_rule_applicable(design, "ING-09", config)
    if app_ing09 == "NA":
        not_applicable.append("ING-09")
    elif design == "INCIERTO":
        not_verified.append(RuleNotVerified("ING-09", "DISENO_INCIERTO_ABSTENCION", "Requiere diseño confirmado."))
    else:
        executed.append("ING-09")
        if design == "ECA":
            has_blind = bool(
                re.search(
                    r"\b(?:double-?blind|single-?blind|triple-?blind|open-?label|doble\s+ciego|cegamiento|enmascaramiento|allocation\s+concealment|ocultamiento\s+de\s+la\s+asignaci[oó]n)\b",
                    anonymized_text,
                    re.IGNORECASE,
                )
            )
            if not has_blind:
                findings.append(
                    make_finding(
                        rule_id="ING-09",
                        family=FamilyCode.ING.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence="ECA sin reporte explícito de cegamiento/enmascaramiento ni ocultamiento de la asignación.",
                        normalized_target=f"{pkg.manuscript_name}:eca_blinding_missing",
                        evidence_fingerprint="eca_missing_blinding",
                    )
                )
            else:
                passed.append("ING-09")
        elif design in ("RS_Metaanalisis", "Cualitativo"):
            has_dual = bool(
                re.search(
                    r"\b(?:two\s+independent\s+reviewers?|independently\s+(?:screened|extracted|coded)|dos\s+revisores?\s+independientes?|por\s+duplicado|doble\s+revisi[oó]n)\b",
                    anonymized_text,
                    re.IGNORECASE,
                )
            )
            if not has_dual:
                findings.append(
                    make_finding(
                        rule_id="ING-09",
                        family=FamilyCode.ING.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence=f"No se reporta selección/codificación independiente por dos evaluadores (diseño {design}).",
                        normalized_target=f"{pkg.manuscript_name}:dual_review_missing",
                        evidence_fingerprint=f"missing_dual_review:{design}",
                    )
                )
            else:
                passed.append("ING-09")
        else:
            passed.append("ING-09")

    # ING-10: Cronología coherente (solo contradicciones en dirección imposible; nunca penaliza exportación reciente)
    executed.append("ING-10")
    ethics_match = re.search(
        r"(?:ethics\s+committee|IRB|comit[eé]\s+de\s+[eé]tica|aprobaci[oó]n\s+[eé]tica|approved)[^\n.]{0,120}",
        anonymized_text,
        re.IGNORECASE,
    )
    recruit_match = re.search(
        r"(?:recruitment\s+(?:began|started|from)|enrolled\s+(?:between|from)|reclutamiento\s+(?:inici[oó]|entre|desde)|pacientes\s+reclutados\s+(?:entre|desde))[^\n.]{0,120}",
        anonymized_text,
        re.IGNORECASE,
    )
    ing10_issue = False
    if ethics_match and recruit_match:
        ethics_date = _parse_date_from_snippet(ethics_match.group(0))
        recruit_date = _parse_date_from_snippet(recruit_match.group(0))
        if ethics_date and recruit_date and ethics_date > recruit_date:
            ing10_issue = True
            findings.append(
                make_finding(
                    rule_id="ING-10",
                    family=FamilyCode.ING.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.CRITICO.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=(
                        f"Inconsistencia cronológica: fecha de aprobación ética ({ethics_date.isoformat()}) "
                        f"posterior al inicio declarado del reclutamiento ({recruit_date.isoformat()})."
                    ),
                    normalized_target=f"{pkg.manuscript_name}:chronology_ethics_after_recruitment",
                    evidence_fingerprint=f"{ethics_date.isoformat()}>{recruit_date.isoformat()}",
                )
            )
    if not ing10_issue:
        passed.append("ING-10")

    # ING-11: Verificación de ORCID y presencia binaria de afiliación en carril aislado
    executed.append("ING-11")
    ing11_issue = False
    if not identity_lane.has_institutional_affiliation:
        ing11_issue = True
        findings.append(
            make_finding(
                rule_id="ING-11",
                family=FamilyCode.ING.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=f"{pkg.manuscript_name} (carril aislado de identidad)",
                evidence="No se detectó declaración de afiliación institucional en el encabezado del manuscrito (chequeo estrictamente binario).",
                normalized_target=f"{pkg.manuscript_name}:affiliation_missing",
                evidence_fingerprint="missing_affiliation",
            )
        )

    for author in identity_lane.authors:
        if not author.orcid:
            continue
        oid = author.orcid
        if not validate_orcid_checksum(oid):
            ing11_issue = True
            findings.append(
                make_finding(
                    rule_id="ING-11",
                    family=FamilyCode.ING.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=f"{pkg.manuscript_name} (ORCID: {oid})",
                    evidence=f"Identificador ORCID '{oid}' falla el dígito verificador ISO 7064 Mod 11-2.",
                    normalized_target=f"orcid:{oid}:checksum",
                    evidence_fingerprint=f"invalid_checksum:{oid}",
                )
            )
            continue

        if http_client.online:
            try:
                resp = http_client.get(
                    f"https://pub.orcid.org/v3.0/{oid}",
                    tier=1,
                    extra_headers={"Accept": "application/json"},
                )
                if resp.status_code == 404:
                    ing11_issue = True
                    findings.append(
                        make_finding(
                            rule_id="ING-11",
                            family=FamilyCode.ING.value,
                            layer="Capas 3-4",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.ADVERTENCIA.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"{pkg.manuscript_name} (ORCID: {oid})",
                            evidence=f"ORCID '{oid}' con checksum válido pero inexistente o desactivado (HTTP 404 en pub.orcid.org).",
                            normalized_target=f"orcid:{oid}:not_found",
                            evidence_fingerprint=f"orcid_404:{oid}",
                        )
                    )
                elif resp.status_code == 200:
                    payload = json.loads(resp.body.decode("utf-8"))
                    status, sim, cand_names = compare_orcid_identity(author.raw_name, payload)
                    if status == "PRIVATE":
                        not_verified.append(
                            RuleNotVerified(
                                rule_id="ING-11",
                                reason_code="ORCID_PERFIL_PRIVADO",
                                detail=f"Perfil ORCID {oid} restringe visibilidad pública del nombre; abstención aplicada.",
                            )
                        )
                    elif status == "MISMATCH":
                        ing11_issue = True
                        findings.append(
                            make_finding(
                                rule_id="ING-11",
                                family=FamilyCode.ING.value,
                                layer="Capas 3-4",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.CRITICO.value,
                                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                location=f"{pkg.manuscript_name} (ORCID: {oid})",
                                evidence=(
                                    f"Discrepancia inequívoca de identidad en ORCID {oid}: autor declarado '{author.raw_name}' "
                                    f"no coincide con nombres registrados {cand_names} (similitud={sim:.2f}, solapamiento de apellidos=0)."
                                ),
                                normalized_target=f"orcid:{oid}:identity_mismatch",
                                evidence_fingerprint=f"mismatch:{oid}:{sim:.2f}",
                            )
                        )
                else:
                    not_verified.append(
                        RuleNotVerified(
                            rule_id="ING-11",
                            reason_code="ORCID_API_ERROR",
                            detail=f"pub.orcid.org devolvió HTTP {resp.status_code} para {oid}.",
                        )
                    )
            except (SecurityError, Exception) as exc:
                not_verified.append(
                    RuleNotVerified("ING-11", "ORCID_RED_NO_DISPONIBLE", f"No se pudo consultar ORCID {oid}: {exc}")
                )

    if not ing11_issue:
        passed.append("ING-11")

    return design, findings, executed, passed, not_applicable, not_verified


_RUT_CANDIDATE_RE = re.compile(r"\b(\d{1,2}\.?\d{3}\.?\d{3}-[\dKk])\b")
_SSN_RE = re.compile(r"\b(\d{3}-\d{2}-\d{4})\b")
_EMAIL_PII_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_PHONE_RE = re.compile(r"(?<!\d)(\+?\d{1,3}[\s-]?\(?\d{1,4}\)?[\s-]?\d{3,4}[\s-]?\d{4})(?!\d)")
_EXACT_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})\b")
_PII_DATE_COL_RE = re.compile(r"(?:dob|birth|nacimiento|admission|ingreso|discharge|alta)", re.IGNORECASE)
_PII_NAME_COL_RE = re.compile(r"(?:patient_?name|nombre_?paciente|full_?name|nombre_?completo|apellido)", re.IGNORECASE)


def _scan_pii_in_datasets_and_case(
    pkg: LoadedPackage,
    design: str,
    anonymized_text: str,
) -> list[Finding]:
    """Escanea microdatos CSV/TSV y reportes de caso en busca de PII sin exponer jamás valores crudos."""
    findings: list[Finding] = []

    for ds in pkg.tabular_datasets:
        for r_idx, row in enumerate(ds.raw_rows, start=2):
            for c_idx, cell in enumerate(row):
                col = ds.columns[c_idx] if c_idx < len(ds.columns) else f"col_{c_idx}"
                val = cell.strip()
                if not val:
                    continue

                # 1. RUT chileno (con validación Módulo 11 real)
                for m in _RUT_CANDIDATE_RE.finditer(val):
                    if validate_chilean_rut(m.group(1)):
                        masked = mask_pii_value("RUT", m.group(1))
                        findings.append(
                            make_finding(
                                rule_id="ING-06",
                                family=FamilyCode.ING.value,
                                layer="Capa 1",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.CRITICO.value,
                                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                                location=f"{ds.name} (fila {r_idx}, col: {col})",
                                evidence=f"Posible RUT chileno válido (Módulo 11) detectado en microdatos clínicos: '{masked}' (valor enmascarado).",
                                normalized_target=f"{ds.name}:{col}:rut",
                                evidence_fingerprint=f"rut:{col}:{masked}",
                            )
                        )
                        break

                # 2. SSN
                m_ssn = _SSN_RE.search(val)
                if m_ssn:
                    masked = mask_pii_value("SSN", m_ssn.group(1))
                    findings.append(
                        make_finding(
                            rule_id="ING-06",
                            family=FamilyCode.ING.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"{ds.name} (fila {r_idx}, col: {col})",
                            evidence=f"Identificador tipo SSN detectado en microdatos clínicos: '{masked}' (valor enmascarado).",
                            normalized_target=f"{ds.name}:{col}:ssn",
                            evidence_fingerprint=f"ssn:{col}:{masked}",
                        )
                    )

                # 3. Correo electrónico en microdatos
                m_email = _EMAIL_PII_RE.search(val)
                if m_email:
                    masked = mask_pii_value("EMAIL", m_email.group(1))
                    findings.append(
                        make_finding(
                            rule_id="ING-06",
                            family=FamilyCode.ING.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"{ds.name} (fila {r_idx}, col: {col})",
                            evidence=f"Correo electrónico personal detectado en microdatos clínicos: '{masked}' (valor enmascarado).",
                            normalized_target=f"{ds.name}:{col}:email",
                            evidence_fingerprint=f"email:{col}:{masked}",
                        )
                    )

                # 4. Fechas exactas de nacimiento/ingreso
                if _PII_DATE_COL_RE.search(col) and _EXACT_DATE_RE.search(val):
                    masked = mask_pii_value("DATE", val)
                    findings.append(
                        make_finding(
                            rule_id="ING-06",
                            family=FamilyCode.ING.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"{ds.name} (fila {r_idx}, col: {col})",
                            evidence=f"Fecha exacta identificable en columna clínica '{col}': '{masked}' (se requieren días relativos o rangos).",
                            normalized_target=f"{ds.name}:{col}:exact_date",
                            evidence_fingerprint=f"exact_date:{col}",
                        )
                    )

                # 5. Columna explícita de nombre de paciente
                if _PII_NAME_COL_RE.search(col) and len(val.split()) >= 2 and not re.match(r"^(?:ID|PAT|SUBJ)[-_]?\d+$", val, re.IGNORECASE):
                    masked = mask_pii_value("NAME", val)
                    findings.append(
                        make_finding(
                            rule_id="ING-06",
                            family=FamilyCode.ING.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"{ds.name} (fila {r_idx}, col: {col})",
                            evidence=f"Nombre personal detectado en columna '{col}' de microdatos clínicos: '{masked}' (enmascarado).",
                            normalized_target=f"{ds.name}:{col}:patient_name",
                            evidence_fingerprint=f"name:{col}",
                        )
                    )

                # 6. Teléfono en columna explícita de contacto
                if re.search(r"(?:phone|tel[eé]fono|celular|mobile)", col, re.IGNORECASE) and _PHONE_RE.search(val):
                    masked = mask_pii_value("PHONE", val)
                    findings.append(
                        make_finding(
                            rule_id="ING-06",
                            family=FamilyCode.ING.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"{ds.name} (fila {r_idx}, col: {col})",
                            evidence=f"Número telefónico detectado en microdatos clínicos ('{col}'): '{masked}' (enmascarado).",
                            normalized_target=f"{ds.name}:{col}:phone",
                            evidence_fingerprint=f"phone:{col}",
                        )
                    )

    # También revisar RUTs chilenos válidos filtrados en el cuerpo de reportes de caso (sobre texto original; evidencia siempre enmascarada)
    if design == "Reporte_de_caso":
        for m in _RUT_CANDIDATE_RE.finditer(pkg.full_text):
            if validate_chilean_rut(m.group(1)):
                masked = mask_pii_value("RUT", m.group(1))
                findings.append(
                    make_finding(
                        rule_id="ING-06",
                        family=FamilyCode.ING.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence=f"Posible RUT chileno identificable en reporte de caso: '{masked}' (enmascarado).",
                        normalized_target=f"{pkg.manuscript_name}:case_rut",
                        evidence_fingerprint=f"case_rut:{masked}",
                    )
                )

    return findings
