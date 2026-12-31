"""Familia 3 — Integridad biomédica de laboratorio (BIO-01 registro ICLAC, BIO-02 secuencias/cebadores)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from health_audit.checks.governance import is_rule_applicable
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

ICLAC_SNAPSHOT_PATH = get_resources_dir() / "iclac_snapshot.json"

_SHORT_AMBIGUOUS_CELL_NAMES = {"KB", "WISH", "L-02", "LO2", "EJ-1"}
_CELL_CONTEXT_RE = re.compile(
    r"\b(?:cell(?:s|\s+line)?|cultured|ATCC|passage|STR\s+profil|in\s+vitro|c[eé]lulas?|l[ií]nea\s+celular|cultivo)\b",
    re.IGNORECASE,
)

_PRIMER_EXPLICIT_RE = re.compile(
    r"(?:5['′]\s*-\s*([A-Za-z]{6,80})\s*-\s*3['′]|"
    r"\b(?:forward|reverse|primer|cebador|oligo(?:nucleotide)?|siRNA|shRNA|sgRNA)\b[^\n.;:]{0,30}[:=]\s*(?:5['′]-?)?([A-Za-z]{8,80})(?:-?3['′])?)",
    re.IGNORECASE,
)

_VALID_IUPAC_DNA_RNA = set("ACGTURYSWKMBDHVN")


def _load_iclac_catalog() -> list[dict[str, Any]]:
    data = json.loads((get_resources_dir() / "iclac_snapshot.json").read_text(encoding="utf-8"))
    return list(data.get("cell_lines", []))


def run_biomed_checks(
    *,
    pkg: LoadedPackage,
    anonymized_text: str,
    anonymized_sections: dict[str, str],
    design: str,
    config: dict[str, Any],
) -> tuple[list[Finding], list[str], list[str], list[str], list[RuleNotVerified]]:
    """Ejecuta BIO-01 (ICLAC) y BIO-02 (secuencias/cebadores) exclusivamente para diseños de laboratorio."""
    findings: list[Finding] = []
    executed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    not_verified: list[RuleNotVerified] = []

    app_bio = is_rule_applicable(design, "BIO", config)
    if app_bio == "NA":
        not_applicable.extend(["BIO-01", "BIO-02"])
        return findings, executed, passed, not_applicable, not_verified

    if pkg.is_scanned_pdf:
        for rid in ("BIO-01", "BIO-02"):
            not_verified.append(RuleNotVerified(rid, "PDF_SIN_CAPA_TEXTO_OCR_REQUERIDO", "Sin capa de texto extraíble."))
        return findings, executed, passed, not_applicable, not_verified

    body_text = "\n".join(v for k, v in anonymized_sections.items() if k != "references")

    # --- BIO-01: Cruce de líneas celulares contra registro versionado ICLAC ---
    executed.append("BIO-01")
    iclac_records = _load_iclac_catalog()
    bio01_hit = False

    for rec in iclac_records:
        canonical = str(rec["name"])
        all_names = [canonical] + [str(a) for a in rec.get("aliases", [])]
        matched_term: str | None = None
        for term in all_names:
            pat = re.compile(rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])", re.IGNORECASE if len(term) > 3 else 0)
            m = pat.search(body_text)
            if not m:
                continue
            # Exigir contexto celular para nombres cortos/ambiguos como "KB" o "WISH"
            if term.upper() in _SHORT_AMBIGUOUS_CELL_NAMES:
                ctx = body_text[max(0, m.start() - 80) : min(len(body_text), m.end() + 80)]
                if not _CELL_CONTEXT_RE.search(ctx):
                    continue
            matched_term = m.group(0)
            break

        if matched_term is not None:
            bio01_hit = True
            findings.append(
                make_finding(
                    rule_id="BIO-01",
                    family=FamilyCode.BIO.value,
                    layer="Capas 1 y 3",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.CRITICO.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=(
                        f"Línea celular registrada como mal identificada/contaminada en ICLAC ({rec['iclac_id']}): "
                        f"'{matched_term}' (origen declarado: {rec['claimed_origin']}; origen real conocido: {rec['authentic_origin']})."
                    ),
                    normalized_target=f"bio01:iclac:{canonical}",
                    evidence_fingerprint=f"{rec['iclac_id']}:{canonical}",
                )
            )
    if not bio01_hit:
        passed.append("BIO-01")

    # --- BIO-02: Validación básica de formato/coherencia de secuencias de nucleótidos y cebadores ---
    executed.append("BIO-02")
    bio02_hit = False
    extracted_primers: list[tuple[str, str]] = []  # (label_ctx, seq_upper)

    for m in _PRIMER_EXPLICIT_RE.finditer(body_text):
        seq = (m.group(1) or m.group(2) or "").strip().upper()
        if not seq:
            continue
        # Verificar que parezca una secuencia de nucleótidos (>= 60 % bases A/C/G/T/U) o esté en formato 5'-...-3'
        acgt_frac = sum(1 for ch in seq if ch in "ACGTU") / len(seq)
        if m.group(1) is None and acgt_frac < 0.60:
            continue
        ctx = body_text[max(0, m.start() - 30) : min(len(body_text), m.end() + 20)].strip()
        extracted_primers.append((ctx, seq))

        invalid_chars = sorted(set(seq) - _VALID_IUPAC_DNA_RNA)
        if invalid_chars:
            bio02_hit = True
            findings.append(
                make_finding(
                    rule_id="BIO-02",
                    family=FamilyCode.BIO.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"Secuencia de nucleótidos '{seq[:40]}' contiene caracteres no IUPAC inválidos: {invalid_chars}.",
                    normalized_target=f"bio02:invalid_chars:{seq[:20]}",
                    evidence_fingerprint=f"invalid:{''.join(invalid_chars)}",
                    human_review_required=True,
                )
            )
            continue

        if len(seq) < 12:
            bio02_hit = True
            findings.append(
                make_finding(
                    rule_id="BIO-02",
                    family=FamilyCode.BIO.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"Cebador/oligonucleótido implausiblemente corto ({len(seq)} nt < 12 nt): '{seq}'.",
                    normalized_target=f"bio02:short:{seq}",
                    evidence_fingerprint=f"short:{len(seq)}:{seq}",
                    human_review_required=True,
                )
            )
            continue

        gc_frac = (seq.count("G") + seq.count("C")) / len(seq)
        homopolymer = re.search(r"([ACGTU])\1{6,}", seq)
        if gc_frac < 0.20 or gc_frac > 0.85 or homopolymer:
            bio02_hit = True
            reason = (
                f"homopolímero '{homopolymer.group(0)}'"
                if homopolymer
                else f"contenido GC extremo ({gc_frac * 100:.1f} %)"
            )
            findings.append(
                make_finding(
                    rule_id="BIO-02",
                    family=FamilyCode.BIO.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"Anomalía estructural en cebador/secuencia '{seq[:40]}' ({len(seq)} nt): {reason}.",
                    normalized_target=f"bio02:struct:{seq[:20]}",
                    evidence_fingerprint=f"struct:{reason}:{seq[:16]}",
                    human_review_required=True,
                )
            )

    # Verificar si un par forward/reverse adyacente tiene exactamente la misma secuencia
    for idx in range(len(extracted_primers) - 1):
        ctx_a, seq_a = extracted_primers[idx]
        ctx_b, seq_b = extracted_primers[idx + 1]
        if (
            seq_a == seq_b
            and re.search(r"\bforward\b", ctx_a, re.IGNORECASE)
            and re.search(r"\breverse\b", ctx_b, re.IGNORECASE)
        ):
            bio02_hit = True
            findings.append(
                make_finding(
                    rule_id="BIO-02",
                    family=FamilyCode.BIO.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"Cebador forward y reverse reportan exactamente la misma secuencia idéntica: '{seq_a[:40]}'.",
                    normalized_target=f"bio02:dup_fwd_rev:{seq_a[:20]}",
                    evidence_fingerprint=f"dup_pair:{seq_a[:20]}",
                    human_review_required=True,
                )
            )

    if not bio02_hit:
        passed.append("BIO-02")

    return findings, executed, passed, not_applicable, not_verified
