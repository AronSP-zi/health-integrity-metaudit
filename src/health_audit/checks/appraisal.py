"""Pre-ficha asistida de evaluación crítica con carga diferida por contexto (Sección 5.2)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from health_audit.ingest.loader import PageText
from health_audit.models import AppraisalItemResult, AppraisalScaleResult
from health_audit.paths import get_checklists_dir

CHECKLISTS_DIR = get_checklists_dir()

_SCALE_FLAG_MAP: dict[str, list[str]] = {
    "jbi": ["jbi_rct.yaml", "jbi_observational.yaml", "jbi_sr.yaml", "jbi_qualitative.yaml", "jbi_case_report.yaml"],
    "mqs": ["mqs.yaml"],
    "rob2": ["rob2.yaml"],
    "amstar2": ["amstar2.yaml"],
    "nos": ["nos.yaml"],
    "sanra": ["sanra.yaml"],
    "care": ["jbi_case_report.yaml"],
    "agree2": ["agree2.yaml"],
    "none": [],
}


def resolve_checklist_files(
    *,
    design: str,
    appraisal_scale: str,
    config: dict[str, Any],
) -> list[str]:
    """Determina exclusivamente los archivos YAML a cargar (carga diferida por contexto)."""
    scale = appraisal_scale.strip().lower()
    if scale == "none":
        return []
    if scale == "auto":
        routing = config.get("appraisal_routing", {})
        return list(routing.get(design, []))
    if scale == "jbi":
        # Selecciona solo la variante JBI correspondiente al diseño si se conoce
        design_jbi = {
            "ECA": ["jbi_rct.yaml"],
            "Observacional": ["jbi_observational.yaml"],
            "RS_Metaanalisis": ["jbi_sr.yaml"],
            "Cualitativo": ["jbi_qualitative.yaml"],
            "Reporte_de_caso": ["jbi_case_report.yaml"],
        }
        return design_jbi.get(design, ["jbi_rct.yaml"])
    return list(_SCALE_FLAG_MAP.get(scale, []))


def run_appraisal_prefill(
    *,
    pages: list[PageText],
    design: str,
    appraisal_scale: str,
    config: dict[str, Any],
) -> list[AppraisalScaleResult]:
    """Carga diferidamente solo las escalas aplicables y extrae evidencia textual sin puntajes."""
    filenames = resolve_checklist_files(
        design=design,
        appraisal_scale=appraisal_scale,
        config=config,
    )
    results: list[AppraisalScaleResult] = []
    checklists_dir = get_checklists_dir()

    for filename in filenames:
        yaml_path = checklists_dir / filename
        if not yaml_path.exists():
            continue
        raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            continue

        item_results: list[AppraisalItemResult] = []
        for item in raw.get("items", []):
            item_id = str(item.get("id", ""))
            question = str(item.get("question", ""))
            verifiability = str(item.get("verifiability", "JUICIO_HUMANO"))

            if verifiability == "JUICIO_HUMANO":
                item_results.append(
                    AppraisalItemResult(
                        item_id=item_id,
                        question=question,
                        verifiability="JUICIO_HUMANO",
                        status="REQUIERE_JUICIO_HUMANO",
                        page=None,
                        excerpt=None,
                    )
                )
                continue

            patterns = list(item.get("patterns_es", [])) + list(item.get("patterns_en", []))
            found_page: int | None = None
            found_excerpt: str | None = None

            for page in pages:
                for pat in patterns:
                    m = re.search(pat, page.text, re.IGNORECASE)
                    if m:
                        start = max(0, m.start() - 60)
                        end = min(len(page.text), m.end() + 100)
                        snippet = re.sub(r"\s+", " ", page.text[start:end]).strip()
                        found_page = page.page_number
                        found_excerpt = snippet
                        break
                if found_page is not None:
                    break

            item_results.append(
                AppraisalItemResult(
                    item_id=item_id,
                    question=question,
                    verifiability="OBJETIVO_TEXTUAL",
                    status="EVIDENCIA_ENCONTRADA" if found_page is not None else "NO_LOCALIZADO_EN_TEXTO",
                    page=found_page,
                    excerpt=found_excerpt,
                )
            )

        results.append(
            AppraisalScaleResult(
                scale_id=str(raw.get("scale_id", yaml_path.stem)),
                scale_name=str(raw.get("scale_name", yaml_path.stem)),
                no_automatic_scoring=bool(raw.get("no_automatic_scoring", True)),
                items=item_results,
            )
        )

    return results
