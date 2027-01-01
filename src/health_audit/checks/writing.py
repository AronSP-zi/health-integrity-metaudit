"""Familia 8 — Redacción científica y huella de paper mills (RED-01..04)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from health_audit.ingest.loader import LoadedPackage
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

TORTURED_PHRASES_PATH = get_resources_dir() / "tortured_phrases.json"

_AI_LEFTOVER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AS_AN_AI", re.compile(r"\b(?:as\s+an\s+AI\s+language\s+model|como\s+modelo\s+de\s+lenguaje(?:\s+de\s+IA)?)\b", re.IGNORECASE)),
    ("REGENERATE_RESPONSE", re.compile(r"\b(?:regenerate\s+response|regenerar\s+respuesta)\b", re.IGNORECASE)),
    ("CERTAINLY_HERE_IS", re.compile(r"\b(?:certainly!\s+here\s+is|sure,\s+here\s+is\s+(?:a|the)\s+(?:revised|rewritten))\b", re.IGNORECASE)),
    ("APOLOGIZE_AI", re.compile(r"\b(?:I\s+apologize,\s+but\s+as\s+an\s+AI|cannot\s+access\s+real-?time\s+information)\b", re.IGNORECASE)),
    ("TEMPLATE_PLACEHOLDER", re.compile(r"\[\s*(?:insert\s+(?:citation|reference|author|table|figure)|insertar\s+(?:cita|referencia|autor))\s*\]", re.IGNORECASE)),
]

_LLM_EVAL_TOPIC_RE = re.compile(
    r"\b(?:evaluat(?:ing|ion\s+of)\s+(?:ChatGPT|GPT-?4|large\s+language\s+models?|LLMs?)|"
    r"ChatGPT\s+responses?|LLM-?generated\s+responses?|"
    r"evaluaci[oó]n\s+de\s+(?:ChatGPT|modelos?\s+de\s+lenguaje))\b",
    re.IGNORECASE,
)

_GUIDELINE_STRUCTURAL_CHECKS: dict[str, tuple[str, list[tuple[str, re.Pattern[str]]]]] = {
    "ECA": (
        "CONSORT",
        [
            ("aleatorización", re.compile(r"\b(?:randomiz|randomis|aleatoriz)\b", re.IGNORECASE)),
            ("cegamiento/ocultamiento", re.compile(r"\b(?:blind|masked|open-?label|ciego|enmascaramiento|concealment|ocultamiento)\b", re.IGNORECASE)),
            ("tamaño muestral/flujo", re.compile(r"\b(?:enrolled|recruited|allocated|reclutad|asignad|sample\s+size|tama[nñ]o\s+muestral)\b", re.IGNORECASE)),
            ("desenlaces/resultados", re.compile(r"\b(?:outcome|desenlace|endpoint|results|resultados)\b", re.IGNORECASE)),
        ],
    ),
    "RS_Metaanalisis": (
        "PRISMA",
        [
            ("criterios de elegibilidad", re.compile(r"\b(?:eligibility|inclusion\s+criteria|criterios\s+de\s+inclusi[oó]n|screened|tamiz)\b", re.IGNORECASE)),
            ("bases de datos", re.compile(r"\b(?:PubMed|MEDLINE|Embase|Cochrane|Scopus)\b", re.IGNORECASE)),
            ("selección de estudios", re.compile(r"\b(?:two\s+independent|reviewers?|revisores?|PRISMA)\b", re.IGNORECASE)),
            ("síntesis/riesgo de sesgo", re.compile(r"\b(?:pooled|meta-?analys|meta-?an[aá]lisis|risk\s+of\s+bias|riesgo\s+de\s+sesgo|I²|I2)\b", re.IGNORECASE)),
        ],
    ),
    "Observacional": (
        "STROBE",
        [
            ("entorno/participantes", re.compile(r"\b(?:cohort|cohorte|participants?|participantes?|patients?|pacientes?|adults?|adultos?)\b", re.IGNORECASE)),
            ("métodos estadísticos", re.compile(r"\b(?:regression|regresi[oó]n|statistical|estad[ií]stic|STROBE|t\(|OR|HR|RR)\b", re.IGNORECASE)),
            ("resultados", re.compile(r"\b(?:results|resultados)\b", re.IGNORECASE)),
        ],
    ),
    "Reporte_de_caso": (
        "CARE",
        [
            ("demografía paciente", re.compile(r"\b(?:year-old|a[nñ]os\s+de\s+edad|patient|paciente)\b", re.IGNORECASE)),
            ("evolución/línea temporal", re.compile(r"\b(?:timeline|clinical\s+course|day\s+\d|evoluci[oó]n|seguimiento|follow-?up)\b", re.IGNORECASE)),
            ("consentimiento informado", re.compile(r"\b(?:informed\s+consent|consentimiento\s+informado)\b", re.IGNORECASE)),
        ],
    ),
    "Revision_narrativa": (
        "SANRA",
        [
            ("objetivo de la revisión", re.compile(r"\b(?:aim|purpose|objective|objetivo|prop[oó]sito)\b", re.IGNORECASE)),
            ("búsqueda bibliográfica", re.compile(r"\b(?:literature\s+search|PubMed|Scopus|b[uú]squeda)\b", re.IGNORECASE)),
            ("limitaciones", re.compile(r"\b(?:limitations?|contradictory|limitaciones?)\b", re.IGNORECASE)),
        ],
    ),
    "Guia_clinica_consenso": (
        "AGREE II",
        [
            ("alcance/guía", re.compile(r"\b(?:guideline|consensus|gu[ií]a|consenso)\b", re.IGNORECASE)),
            ("recomendaciones/evidencia", re.compile(r"\b(?:recommend|evidence|LoE|GoR|GRADE|recomendaci[oó]n)\b", re.IGNORECASE)),
            ("financiamiento/declaración", re.compile(r"\b(?:funding|disclosure|conflict|financiamiento)\b", re.IGNORECASE)),
        ],
    ),
}

# Abreviaturas biomédicas, estadísticas, editoriales y números romanos universales exentos de RED-04
_STANDARD_ABBREVIATIONS = {
    "DNA", "RNA", "PCR", "HIV", "AIDS", "WHO", "OMS", "FDA", "EMA", "CDC", "NIH", "NHS",
    "BMI", "IMC", "SBP", "DBP", "PAS", "PAD", "ECG", "EEG", "MRI", "PET", "ICU", "UCI",
    "RCT", "ECA", "ITT", "IRB", "OR", "RR", "HR", "CI", "IC", "SD", "DE", "SE", "IQR",
    "MD", "SMD", "AUC", "ROC", "ANOVA", "MANOVA", "SPSS", "SAS", "IBM", "PDF", "URL",
    "DOI", "ORCID", "ISBN", "ISSN", "HTTP", "HTTPS", "HTML", "XML", "CSV", "TSV", "UTF",
    "USA", "UK", "EU", "COVID", "SARS", "MERS", "MERS", "PHQ", "GAD", "VAS", "EVA",
    "ESMO", "ESO", "ASCO", "NCCN", "EORTC", "CONSORT", "PRISMA", "STROBE", "CARE",
    "SANRA", "AGREE", "GRADE", "PROSPERO", "OSF", "ICLAC", "FAIR", "PICO", "PFS", "DFS",
    "EFS", "IHC", "NGS", "TNM", "ECOG", "BRCA", "HER", "ER", "PR", "TNBC", "ABC", "EBC",
    "BCY", "PARP", "CDK", "PDL", "CTLA", "VEGF", "EGFR", "KRAS", "BRAF", "ALK", "ROS",
    "ATM", "CHEK", "PALB", "TP53", "MMR", "MSI", "HRD", "GNRH", "LHRH", "SERM", "SERD",
    "OFS", "ART", "IVF", "FSH", "AMH", "BMD", "DEXA", "DXA", "RRSO", "RRM", "MRI",
    "HBOC", "OC", "BC", "ET", "CT", "RT", "HT", "MT", "LOE", "GOR", "MCBS", "ESCAT",
    "II", "III", "IV", "VI", "VII", "VIII", "IX", "XI", "XII", "XIII", "XIV", "XV",
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
    "MIN", "MAX", "AVG", "STD", "VAR", "LOG", "EXP", "LLM", "LLMS", "GPT", "NLP", "CNN",
    "SVM", "KNN", "PCA", "SHAP", "LIME", "API", "JSON", "YAML", "SQL", "CPU", "GPU", "RAM",
    "MINSAL", "FONDECYT", "ANID", "CONICYT", "UNAM", "CSIC", "IRCCS", "EOC", "NCI", "MSK",
    "HBA", "CRP", "ALT", "AST", "GFR", "EGFR", "HDL", "LDL", "VLDL", "TSH", "PSA", "CEA",
    "AFP", "LDH", "WBC", "RBC", "PLT", "INR", "PT", "PTT", "APTT", "BNP", "NT", "CK",
    "USA", "CAN", "AUS", "GER", "FRA", "ITA", "ESP", "GBR", "JPN", "CHN", "KOR", "BRA",
    "ST", "ND", "RD", "TH", "VS", "ET", "AL", "NO", "YES", "NA", "NR", "NS", "ND",
    "TABLE", "FIG", "REF", "SUPPL", "APP", "VOL", "ISS", "PP", "ED", "EDS", "INC", "LTD",
    "FUNDING", "DISCLOSURE", "ABSTRACT", "METHODS", "RESULTS", "DISCUSSION", "REFERENCES",
    "SPECIAL", "ARTICLE", "KEY", "WORDS", "NOTE", "OPEN", "ACCESS", "ALL", "RIGHTS",
    "PLOS", "ONE", "BMC", "PMID", "PMCID", "EISSN", "JAMA", "BMJ", "NEJM", "LANCET",
    "MDPI", "IEEE", "SAGE", "WILEY", "NATURE", "ELSEVIER", "SPRINGER", "FRONTIERS",
    "CROSSREF", "PUBMED", "MEDLINE", "EMBASE", "SCOPUS", "COCHRANE", "PRISMA",
}


# Términos académicos legítimos en medicina, psicología y estadística protegidos contra falsos positivos en RED-01
PHRASE_WHITELIST: frozenset[str] = frozenset(
    {
        "adverse event",
        "artificial intelligence",
        "artificial neural network",
        "big data",
        "blood pressure",
        "brain organization",
        "breast cancer",
        "cell death",
        "central nervous system",
        "clinical trial",
        "cognitive processing",
        "confidence interval",
        "control group",
        "convolutional neural network",
        "coronary artery disease",
        "cox regression",
        "credible interval",
        "deep learning",
        "deep neural network",
        "double-blind",
        "effect size",
        "facial expression processing",
        "feedback processing",
        "fixed effect",
        "fixed effects",
        "gene expression",
        "genetic algorithm",
        "global health",
        "glucose tolerance",
        "hazard ratio",
        "heart failure",
        "immune response",
        "inflammatory response",
        "information processing",
        "insulin resistance",
        "intervention group",
        "kaplan-meier",
        "kidney failure",
        "linear regression",
        "liver failure",
        "logistic regression",
        "machine learning",
        "malignant growth",
        "mean squared error",
        "mental health",
        "meta-analysis",
        "mixed effects",
        "myocardial infarction",
        "naive bayes",
        "natural language processing",
        "neural network",
        "odds ratio",
        "oxidative stress",
        "p-value",
        "peripheral nervous system",
        "placebo group",
        "prediction interval",
        "programmed cell death",
        "public health",
        "quality of life",
        "random effect",
        "random effects",
        "random forest",
        "randomized controlled trial",
        "reinforcement learning",
        "renal failure",
        "respiratory failure",
        "risk ratio",
        "root mean square error",
        "self-regulated learning",
        "signal to noise",
        "standard deviation",
        "standard error",
        "statistical significance",
        "stem cell",
        "supervised learning",
        "support vector machine",
        "survival analysis",
        "transfer learning",
        "treatment group",
        "tumor microenvironment",
        "unsupervised learning",
    }
)


def _load_tortured_phrases() -> list[dict[str, str]]:
    data = json.loads((get_resources_dir() / "tortured_phrases.json").read_text(encoding="utf-8"))
    return list(data.get("phrases", []))


def _is_whitelisted_match(body_text: str, start: int, end: int, phrase_low: str) -> bool:
    """Devuelve True si la frase está en PHRASE_WHITELIST o cae dentro de un término legítimo más largo."""
    if phrase_low in PHRASE_WHITELIST:
        return True
    win_lo = max(0, start - 32)
    win_hi = min(len(body_text), end + 32)
    window_low = body_text[win_lo:win_hi].lower()
    rel_s = start - win_lo
    rel_e = end - win_lo
    for wl in PHRASE_WHITELIST:
        if len(wl) < len(phrase_low) or phrase_low not in wl:
            continue
        pos = window_low.find(wl)
        while pos != -1:
            if pos <= rel_s and rel_e <= pos + len(wl):
                return True
            pos = window_low.find(wl, pos + 1)
    return False


def _is_inside_quotes(text: str, start: int, end: int) -> bool:
    """Determina si el intervalo [start, end] aparece dentro de una cita textual entrecomillada."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    line = text[line_start:line_end]
    rel_s = start - line_start
    rel_e = end - line_start
    for qm in re.finditer(r'["“][^"”]{5,400}["”]', line):
        if qm.start() <= rel_s and rel_e <= qm.end():
            return True
    return False


def run_writing_checks(
    *,
    pkg: LoadedPackage,
    anonymized_text: str,
    anonymized_sections: dict[str, str],
    design: str,
    config: dict[str, Any],
) -> tuple[list[Finding], list[str], list[str], list[str], list[RuleNotVerified]]:
    """Ejecuta RED-01 (tortured phrases), RED-02 (restos IA), RED-03 (guías) y RED-04 (abreviaturas/contradicciones)."""
    findings: list[Finding] = []
    executed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    not_verified: list[RuleNotVerified] = []

    if pkg.is_scanned_pdf:
        for rid in ("RED-01", "RED-02", "RED-03", "RED-04"):
            not_verified.append(RuleNotVerified(rid, "PDF_SIN_CAPA_TEXTO_OCR_REQUERIDO", "Sin capa de texto extraíble."))
        return findings, executed, passed, not_applicable, not_verified

    body_text = "\n".join(v for k, v in anonymized_sections.items() if k != "references")

    # --- RED-01: Diccionario versionado de tortured phrases (con PHRASE_WHITELIST y límites sensibles a guion) ---
    executed.append("RED-01")
    red01_hit = False
    for entry in _load_tortured_phrases():
        phrase = str(entry["phrase"]).strip()
        phrase_low = phrase.lower()
        if not phrase or phrase_low in PHRASE_WHITELIST:
            continue
        std_term = str(entry["standard_term"])
        # Límites sensibles a guion: impide falsos positivos dentro de palabras compuestas (ej. self-regulated learning)
        pat = re.compile(rf"(?<![A-Za-z0-9\-]){re.escape(phrase)}(?![A-Za-z0-9\-])", re.IGNORECASE)
        matched: re.Match[str] | None = None
        for cand in pat.finditer(body_text):
            if not _is_whitelisted_match(body_text, cand.start(), cand.end(), phrase_low):
                matched = cand
                break
        if matched:
            red01_hit = True
            ctx = body_text[max(0, matched.start() - 40) : min(len(body_text), matched.end() + 50)].strip()
            findings.append(
                make_finding(
                    rule_id="RED-01",
                    family=FamilyCode.RED.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=(
                        f"Tortured phrase detectada: '{matched.group(0)}' (término científico estándar: '{std_term}'). "
                        f"Contexto: '{ctx}'."
                    ),
                    normalized_target=f"red01:{phrase_low}",
                    evidence_fingerprint=phrase_low,
                    human_review_required=True,
                )
            )
    if not red01_hit:
        passed.append("RED-01")

    # --- RED-02: Restos de generación por IA sin editar (con excepción contextual LLM en v1.6.0) ---
    executed.append("RED-02")
    red02_hit = False
    header_abstract_methods = "\n".join(
        anonymized_sections.get(k, "") for k in ("header", "abstract", "methods")
    )
    is_llm_eval_study = bool(_LLM_EVAL_TOPIC_RE.search(header_abstract_methods))

    for label, pat in _AI_LEFTOVER_PATTERNS:
        m = pat.search(body_text)
        if not m:
            continue
        quoted = _is_inside_quotes(body_text, m.start(), m.end())
        if quoted and is_llm_eval_study:
            findings.append(
                make_finding(
                    rule_id="RED-02",
                    family=FamilyCode.RED.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.INFORMATIVO.value,
                    pattern_class=PatternClass.NEUTRO_INFORMATIVO.value,
                    location=pkg.manuscript_name,
                    evidence=(
                        f"Frase típica de LLM ('{m.group(0)}') detectada dentro de cita textual en estudio que evalúa LLMs; "
                        "excepción contextual aplicada (v1.6.0)."
                    ),
                    normalized_target=f"red02:ctx_llm:{label}",
                    evidence_fingerprint=f"ctx:{label}",
                )
            )
        else:
            red02_hit = True
            ctx = body_text[max(0, m.start() - 30) : min(len(body_text), m.end() + 50)].strip()
            findings.append(
                make_finding(
                    rule_id="RED-02",
                    family=FamilyCode.RED.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"Resto de generación por IA sin editar ({label}): '{m.group(0)}'. Contexto: '{ctx}'.",
                    normalized_target=f"red02:{label}",
                    evidence_fingerprint=m.group(0).lower(),
                    human_review_required=True,
                )
            )
    if not red02_hit:
        passed.append("RED-02")

    # --- RED-03: Coherencia estructural contra guías CONSORT/PRISMA/STROBE/CARE/SANRA/AGREE II ---
    if design not in _GUIDELINE_STRUCTURAL_CHECKS:
        not_applicable.append("RED-03")
    else:
        executed.append("RED-03")
        guide_name, checks = _GUIDELINE_STRUCTURAL_CHECKS[design]
        missing_elems = [lbl for lbl, pat in checks if not pat.search(body_text)]
        if len(missing_elems) >= 2:
            findings.append(
                make_finding(
                    rule_id="RED-03",
                    family=FamilyCode.RED.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"Omisiones estructurales respecto a la guía {guide_name} (diseño {design}): {', '.join(missing_elems)}.",
                    normalized_target=f"red03:{guide_name}",
                    evidence_fingerprint=",".join(missing_elems),
                )
            )
        else:
            passed.append("RED-03")

    # --- RED-04: Abreviaturas sin definir y contradicciones Resumen vs. Resultados ---
    executed.append("RED-04")
    red04_hit = False

    # 1. Contradicción de tamaño muestral total N en Resumen vs. Resultados (sin mención de pérdidas/exclusiones)
    abs_txt = anonymized_sections.get("abstract", "")
    res_txt = anonymized_sections.get("results", "")
    if abs_txt and res_txt:
        abs_n_m = re.search(r"\b(?:total\s+of\s+|enrolled\s+|included\s+|N\s*=\s*)(\d{2,5})\s*(?:patients|participants|adults|pacientes|participantes|sujetos)?", abs_txt, re.IGNORECASE)
        res_n_m = re.search(r"\b(?:total\s+of\s+|enrolled\s+|analyzed\s+|N\s*=\s*)(\d{2,5})\s*(?:patients|participants|adults|pacientes|participantes|sujetos)?", res_txt, re.IGNORECASE)
        if abs_n_m and res_n_m:
            n_abs, n_res = int(abs_n_m.group(1)), int(res_n_m.group(1))
            has_attrition_note = bool(
                re.search(r"\b(?:excluded|lost\s+to\s+follow|dropout|attrition|subgroup|per\s+arm|per\s+group|excluid|p[eé]rdida|subgrupo|por\s+brazo)\b", res_txt, re.IGNORECASE)
            )
            if n_abs != n_res and not has_attrition_note and abs(n_abs - n_res) / max(n_abs, n_res) > 0.10:
                red04_hit = True
                findings.append(
                    make_finding(
                        rule_id="RED-04",
                        family=FamilyCode.RED.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                        location=f"{pkg.manuscript_name} (Resumen vs. Resultados)",
                        evidence=f"Posible contradicción de tamaño muestral total entre Resumen (N={n_abs}) y Resultados (N={n_res}) sin explicación de exclusiones/pérdidas.",
                        normalized_target=f"red04:n_mismatch:{n_abs}:{n_res}",
                        evidence_fingerprint=f"n_abs={n_abs}!=n_res={n_res}",
                    )
                )

    # 2. Abreviaturas no estándar usadas >= 3 veces sin definición en el manuscrito
    # Solo evaluar en secciones narrativas (omitiendo leyendas de tablas y listas de panelistas/iniciales en guías)
    narrative_for_abbr = "\n".join(
        anonymized_sections.get(s, "") for s in ("abstract", "introduction", "methods", "results", "discussion", "conclusions")
    )
    if narrative_for_abbr and design != "Guia_clinica_consenso":
        acronyms = re.findall(r"\b([A-Z]{3,6})\b", narrative_for_abbr)
        counts: dict[str, int] = {}
        for acr in acronyms:
            if acr in _STANDARD_ABBREVIATIONS:
                continue
            counts[acr] = counts.get(acr, 0) + 1
        undefined_acrs: list[str] = []
        for acr in sorted(counts.keys()):
            if counts[acr] < 3:
                continue
            defined = bool(
                re.search(rf"\(\s*{re.escape(acr)}\s*\)", body_text)
                or re.search(rf"\b{re.escape(acr)}\s*[,:=]\s*[A-Za-z]", body_text)
            )
            if not defined:
                undefined_acrs.append(f"{acr} ({counts[acr]}x)")
        if undefined_acrs:
            red04_hit = True
            findings.append(
                make_finding(
                    rule_id="RED-04",
                    family=FamilyCode.RED.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                    location=pkg.manuscript_name,
                    evidence=f"Abreviaturas no estándar utilizadas repetidamente sin definición explícita: {', '.join(undefined_acrs[:6])}.",
                    normalized_target=f"{pkg.manuscript_name}:undefined_abbr",
                    evidence_fingerprint=",".join(undefined_acrs[:6]),
                )
            )

    if not red04_hit:
        passed.append("RED-04")

    return findings, executed, passed, not_applicable, not_verified
