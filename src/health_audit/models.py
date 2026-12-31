"""Contratos de datos estrictos, enums, canonicalización y triage (v1.6.0)."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class FamilyCode(str, Enum):
    """Los 13 códigos oficiales de familia mapeados a las 11 familias temáticas."""

    ING = "ING"
    IMG = "IMG"
    BIO = "BIO"
    NUM = "NUM"
    PSI = "PSI"
    SYN = "SYN"
    TAB = "TAB"
    REF = "REF"
    CLM = "CLM"
    RED = "RED"
    REP = "REP"
    SEC = "SEC"
    META = "META"


THEMATIC_FAMILY_MAP: dict[str, str] = {
    "ING": "1. Gobernanza, ética, rigor, ceguera e identidad",
    "IMG": "2. Forense de imágenes y figuras",
    "BIO": "3. Integridad biomédica de laboratorio",
    "NUM": "4. Forense estadística, psicométrica y de síntesis",
    "PSI": "4. Forense estadística, psicométrica y de síntesis",
    "SYN": "4. Forense estadística, psicométrica y de síntesis",
    "TAB": "5. Tablas, microdatos y simulación encubierta",
    "REF": "6. Referencias y artículos zombies",
    "CLM": "7. Afirmaciones, verificación OA y engaño in silico",
    "RED": "8. Redacción científica y huella de paper mills",
    "REP": "9. Reproducibilidad, código y búsquedas",
    "SEC": "10. Seguridad anti-evasión, privacidad y ciberseguridad",
    "META": "11. Trazabilidad y gobernanza del propio filtro",
}


class Certainty(str, Enum):
    DET = "DET"
    HEUR = "HEUR"


class Maturity(str, Enum):
    STABLE = "STABLE"
    EXPERIMENTAL = "EXPERIMENTAL"


class Severity(str, Enum):
    CRITICO = "CRITICO"
    ADVERTENCIA = "ADVERTENCIA"
    INFORMATIVO = "INFORMATIVO"


class PatternClass(str, Enum):
    PROBABLE_ERROR_HONESTO = "PROBABLE_ERROR_HONESTO"
    FALLO_METODOLOGICO_O_REPORTE = "FALLO_METODOLOGICO_O_REPORTE"
    COMPATIBLE_CON_MANIPULACION_O_FABRICACION = "COMPATIBLE_CON_MANIPULACION_O_FABRICACION"
    NEUTRO_INFORMATIVO = "NEUTRO_INFORMATIVO"


class TriageLevel(str, Enum):
    LIMPIO_O_MENOR = "LIMPIO_O_MENOR"
    REVISION_METODOLOGICA_REQUERIDA = "REVISION_METODOLOGICA_REQUERIDA"
    ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD = "ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD"


TRIAGE_EXIT_CODES: dict[str, int] = {
    TriageLevel.LIMPIO_O_MENOR.value: 0,
    TriageLevel.REVISION_METODOLOGICA_REQUERIDA.value: 2,
    TriageLevel.ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD.value: 3,
}

SEVERITY_RANK: dict[str, int] = {
    Severity.CRITICO.value: 0,
    Severity.ADVERTENCIA.value: 1,
    Severity.INFORMATIVO.value: 2,
}

PATTERN_RANK: dict[str, int] = {
    PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value: 0,
    PatternClass.FALLO_METODOLOGICO_O_REPORTE.value: 1,
    PatternClass.PROBABLE_ERROR_HONESTO.value: 2,
    PatternClass.NEUTRO_INFORMATIVO.value: 3,
}

_FLOAT_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])(-?\d+\.\d+)(?![A-Za-z0-9_])")
_WHITESPACE_RE = re.compile(r"\s+")


def canonicalize_text(value: str) -> str:
    """Canonicaliza texto para hashing estable entre sistemas operativos (Unicode NFC, minúsculas, flotantes a 4 dec)."""
    nfc = unicodedata.normalize("NFC", str(value)).strip().lower()
    collapsed = _WHITESPACE_RE.sub(" ", nfc)

    def _fmt_float(match: re.Match[str]) -> str:
        try:
            return f"{float(match.group(1)):.4f}"
        except ValueError:
            return match.group(1)

    return _FLOAT_TOKEN_RE.sub(_fmt_float, collapsed)


def compute_finding_id(rule_id: str, normalized_target: str, evidence_fingerprint: str) -> str:
    """Calcula finding_id estable (SHA-256[:12]) independiente de paginación o párrafo."""
    payload = f"{rule_id.strip().upper()}|{canonicalize_text(normalized_target)}|{canonicalize_text(evidence_fingerprint)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True)
class Finding:
    """Hallazgo determinístico o heurístico emitido por cualquier regla."""

    finding_id: str
    rule_id: str
    family: str
    layer: str
    certainty: str
    maturity: str
    severity: str
    pattern_class: str
    location: str
    evidence: str
    retraction_taxonomy: str | None = None
    human_review_required: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.finding_id, str) or len(self.finding_id) != 12:
            raise ValueError(f"finding_id inválido: {self.finding_id!r}")
        if self.family not in {item.value for item in FamilyCode}:
            raise ValueError(f"family inválido: {self.family!r}")
        if self.certainty not in {item.value for item in Certainty}:
            raise ValueError(f"certainty inválido: {self.certainty!r}")
        if self.maturity not in {item.value for item in Maturity}:
            raise ValueError(f"maturity inválido: {self.maturity!r}")
        if self.severity not in {item.value for item in Severity}:
            raise ValueError(f"severity inválido: {self.severity!r}")
        if self.pattern_class not in {item.value for item in PatternClass}:
            raise ValueError(f"pattern_class inválido: {self.pattern_class!r}")
        if self.pattern_class == PatternClass.NEUTRO_INFORMATIVO.value:
            if self.severity != Severity.INFORMATIVO.value and self.layer != "Interna":
                raise ValueError(
                    f"NEUTRO_INFORMATIVO solo permitido para INFORMATIVO o capa Interna: {self.rule_id}"
                )
        if self.maturity == Maturity.EXPERIMENTAL.value and self.severity == Severity.CRITICO.value:
            raise ValueError(
                f"Regla EXPERIMENTAL {self.rule_id} no puede emitir severity=CRITICO (acotada a ADVERTENCIA)."
            )
        if (
            self.certainty == Certainty.HEUR.value or self.maturity == Maturity.EXPERIMENTAL.value
        ) and not self.human_review_required:
            object.__setattr__(self, "human_review_required", True)
        if not self.evidence or not isinstance(self.evidence, str):
            raise ValueError(f"evidence obligatoria y no vacía para {self.rule_id}")

    def sort_key(self) -> tuple[int, int, str, str, str]:
        return (
            SEVERITY_RANK[self.severity],
            PATTERN_RANK[self.pattern_class],
            self.rule_id,
            self.location,
            self.finding_id,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(**data)


def make_finding(
    *,
    rule_id: str,
    family: str,
    layer: str,
    certainty: str,
    maturity: str,
    severity: str,
    pattern_class: str,
    location: str,
    evidence: str,
    normalized_target: str,
    evidence_fingerprint: str,
    retraction_taxonomy: str | None = None,
    human_review_required: bool = False,
) -> Finding:
    """Constructor canónico de Finding asegurando finding_id determinístico."""
    fid = compute_finding_id(rule_id, normalized_target, evidence_fingerprint)
    needs_human = bool(
        human_review_required
        or certainty == Certainty.HEUR.value
        or maturity == Maturity.EXPERIMENTAL.value
    )
    return Finding(
        finding_id=fid,
        rule_id=rule_id,
        family=family,
        layer=layer,
        certainty=certainty,
        maturity=maturity,
        severity=severity,
        pattern_class=pattern_class,
        location=location,
        evidence=evidence,
        retraction_taxonomy=retraction_taxonomy,
        human_review_required=needs_human,
    )


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Ordena hallazgos determinísticamente sin duplicados exactos de finding_id."""
    dedup: dict[str, Finding] = {}
    for finding in findings:
        dedup[finding.finding_id] = finding
    return sorted(dedup.values(), key=lambda f: f.sort_key())


def compute_triage(findings: list[Finding]) -> str:
    """Calcula el nivel de triage agregado según la regla estricta v1.6.0.

    Solo hallazgos STABLE con severity == CRITICO pueden disparar
    ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD.
    """
    stable_critical = [
        f
        for f in findings
        if f.maturity == Maturity.STABLE.value and f.severity == Severity.CRITICO.value
    ]

    # Condición 1: al menos una señal STABLE + CRITICO + COMPATIBLE_CON_MANIPULACION_O_FABRICACION
    if any(
        f.pattern_class == PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value
        for f in stable_critical
    ):
        return TriageLevel.ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD.value

    # Condición 2: convergencia de >= 3 hallazgos CRITICO independientes de reglas STABLE
    unique_critical_units = {(f.rule_id, f.finding_id) for f in stable_critical}
    if len(unique_critical_units) >= 3:
        return TriageLevel.ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD.value

    # Condición intermedia: REVISION_METODOLOGICA_REQUERIDA
    needs_method_review = any(
        f.severity == Severity.CRITICO.value
        or f.pattern_class == PatternClass.FALLO_METODOLOGICO_O_REPORTE.value
        or f.pattern_class == PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value
        or (f.maturity == Maturity.EXPERIMENTAL.value and f.severity == Severity.ADVERTENCIA.value)
        or (f.certainty == Certainty.HEUR.value and f.severity == Severity.ADVERTENCIA.value)
        for f in findings
    )
    if needs_method_review:
        return TriageLevel.REVISION_METODOLOGICA_REQUERIDA.value

    return TriageLevel.LIMPIO_O_MENOR.value


@dataclass(frozen=True)
class RuleNotVerified:
    rule_id: str
    reason_code: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class AppraisalItemResult:
    item_id: str
    question: str
    verifiability: str
    status: str
    page: int | None = None
    excerpt: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AppraisalScaleResult:
    scale_id: str
    scale_name: str
    no_automatic_scoring: bool
    items: list[AppraisalItemResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scale_id": self.scale_id,
            "scale_name": self.scale_name,
            "no_automatic_scoring": self.no_automatic_scoring,
            "items": [item.to_dict() for item in self.items],
        }


@dataclass
class ResubmissionDiff:
    previous_run_id: str
    current_run_id: str
    resolved: list[dict[str, Any]] = field(default_factory=list)
    persisting: list[dict[str, Any]] = field(default_factory=list)
    new: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "previous_run_id": self.previous_run_id,
            "current_run_id": self.current_run_id,
            "summary": {
                "resolved_count": len(self.resolved),
                "persisting_count": len(self.persisting),
                "new_count": len(self.new),
            },
            "resolved": self.resolved,
            "persisting": self.persisting,
            "new": self.new,
        }


def reconcile_disjoint_rule_sets(
    *,
    findings: list[Finding],
    rules_executed: list[str],
    rules_passed: list[str],
    rules_not_applicable: list[str],
    rules_not_verified: list[RuleNotVerified],
) -> tuple[list[str], list[str], list[str], list[RuleNotVerified]]:
    """Garantiza invariante estricta de conjuntos disjuntos entre findings reportables, passed, NA y NV."""
    all_finding_ids = {f.rule_id for f in findings}
    reportable_ids = {
        f.rule_id
        for f in findings
        if f.severity in (Severity.CRITICO.value, Severity.ADVERTENCIA.value)
    }

    # 1. N/A nunca puede contener una regla que emitió hallazgos ni que se ejecutó como pasada
    clean_na = sorted(set(rules_not_applicable) - all_finding_ids)
    na_set = set(clean_na)

    # 2. Normalizar NV: excluir reglas N/A; si una regla emitió hallazgo reportable y además
    # tuvo un sub-chequeo parcial no verificado, registrar el sub-chequeo con sufijo '-partial'
    clean_nv: list[RuleNotVerified] = []
    for nv in rules_not_verified:
        if nv.rule_id in na_set:
            continue
        if nv.rule_id in reportable_ids:
            clean_nv.append(
                RuleNotVerified(
                    rule_id=f"{nv.rule_id}-partial",
                    reason_code=nv.reason_code,
                    detail=nv.detail,
                )
            )
        else:
            clean_nv.append(nv)

    nv_ids = {nv.rule_id for nv in clean_nv}

    # 3. rules_passed estrictamente disjunto de reportable_ids, na_set y nv_ids
    clean_passed = sorted(set(rules_passed) - reportable_ids - na_set - nv_ids)
    clean_executed = sorted((set(rules_executed) | all_finding_ids | set(clean_passed)) - na_set)

    return clean_executed, clean_passed, clean_na, clean_nv


@dataclass
class AuditManifest:
    run_id: str
    spec_version: str
    app_version: str
    mode: str
    detected_design: str
    detected_language: str
    triage_level: str
    exit_code: int
    environment: dict[str, Any]
    config_sha256: str
    catalog_manifest_sha256: str
    catalog_versions: list[dict[str, Any]]
    endpoints_queried: list[str]
    input_files_sha256_pre: dict[str, str]
    input_files_sha256_post: dict[str, str]
    meta_04_inputs_unchanged: bool
    output_files_sha256: dict[str, str]
    rules_executed: list[str]
    rules_passed: list[str]
    rules_not_applicable: list[str]
    rules_not_verified: list[dict[str, str]]
    appraisal_prefill: list[dict[str, Any]]
    counts_by_severity: dict[str, int]
    counts_by_pattern_class: dict[str, int]
    findings: list[dict[str, Any]]

    def __post_init__(self) -> None:
        all_finding_ids = {f["rule_id"] for f in self.findings}
        reportable_ids = {
            f["rule_id"]
            for f in self.findings
            if f["severity"] in (Severity.CRITICO.value, Severity.ADVERTENCIA.value)
        }
        passed_set = set(self.rules_passed)
        na_set = set(self.rules_not_applicable)
        nv_set = {r["rule_id"] for r in self.rules_not_verified}

        if na_set & all_finding_ids:
            raise ValueError(
                f"Invariante violada: reglas en findings y rules_not_applicable simultáneamente: {sorted(na_set & all_finding_ids)}"
            )
        if na_set & passed_set:
            raise ValueError(
                f"Invariante violada: reglas en rules_passed y rules_not_applicable simultáneamente: {sorted(na_set & passed_set)}"
            )
        if na_set & nv_set:
            raise ValueError(
                f"Invariante violada: reglas en rules_not_verified y rules_not_applicable simultáneamente: {sorted(na_set & nv_set)}"
            )
        if passed_set & reportable_ids:
            raise ValueError(
                f"Invariante violada: reglas con hallazgos CRITICO/ADVERTENCIA en rules_passed: {sorted(passed_set & reportable_ids)}"
            )
        if passed_set & nv_set:
            raise ValueError(
                f"Invariante violada: reglas en rules_passed y rules_not_verified simultáneamente: {sorted(passed_set & nv_set)}"
            )
        if reportable_ids & nv_set:
            raise ValueError(
                f"Invariante violada: reglas con hallazgos reportables en rules_not_verified: {sorted(reportable_ids & nv_set)}"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
