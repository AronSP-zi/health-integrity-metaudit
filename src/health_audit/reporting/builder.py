"""Generador seguro de audit_manifest.json, resubmission_diff.json y reporte_autor.html (SEC-05, META-01..05)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from health_audit import APP_NAME, AUTHOR_NAME, AUTHOR_ORCID, __version__, get_citation_identifier
from health_audit.ingest.security import escape_html_strict
from health_audit.manifest import sha256_bytes
from health_audit.models import (
    AuditManifest,
    Certainty,
    Maturity,
    ResubmissionDiff,
)

REPORT_CSP_HEADER = (
    "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; "
    "style-src 'unsafe-inline'; img-src data:;"
)


def build_methods_citation(manifest: AuditManifest) -> str:
    """Genera el párrafo listo para Métodos / Agradecimientos con versión, ORCID, identificador y run_id."""
    citation_ref = get_citation_identifier()
    return (
        f"El manuscrito fue sometido a verificación pre-revisión por pares con {APP_NAME} "
        f"v{__version__} (especificación v{manifest.spec_version}, autor: {AUTHOR_NAME}, "
        f"ORCID: {AUTHOR_ORCID}, {citation_ref}), ejecutado en modo {manifest.mode} "
        f"(run_id: {manifest.run_id})."
    )


def render_html_report(
    manifest: AuditManifest,
    diff: ResubmissionDiff | None = None,
) -> str:
    """Genera reporte_autor.html autocontenido, anti-XSS (SEC-05), sin reescrituras (META-04)."""
    esc = escape_html_strict

    stable_det = [
        f
        for f in manifest.findings
        if f["certainty"] == Certainty.DET.value and f["maturity"] == Maturity.STABLE.value
    ]
    exp_or_heur = [
        f
        for f in manifest.findings
        if f["certainty"] == Certainty.HEUR.value or f["maturity"] == Maturity.EXPERIMENTAL.value
    ]

    def _render_findings_table(rows: list[dict[str, Any]], empty_msg: str) -> str:
        if not rows:
            return f"<p class='muted'>{esc(empty_msg)}</p>"
        tr_list: list[str] = []
        for f in rows:
            sev = esc(f["severity"])
            pat = esc(f["pattern_class"])
            cert = esc(f["certainty"])
            mat = esc(f["maturity"])
            human_tag = " <span class='badge badge-heur'>VERIFICACIÓN HUMANA</span>" if f.get("human_review_required") else ""
            ev_raw = str(f["evidence"])
            if f["rule_id"] in ("CLM-02a", "CLM-02b") and " || " in ev_raw:
                left_side, right_side = ev_raw.split(" || ", 1)
                ev_html = (
                    "<div class='side-by-side'>"
                    f"<div><strong>Manuscrito</strong><br>{esc(left_side)}</div>"
                    f"<div><strong>Fuente OA citada</strong><br>{esc(right_side)}</div>"
                    "</div>"
                )
            else:
                ev_html = esc(ev_raw)
            tr_list.append(
                "<tr>"
                f"<td><code>{esc(f['rule_id'])}</code><br><small>{esc(f['family'])} · {esc(f['layer'])}</small></td>"
                f"<td><span class='badge badge-{sev.lower()}'>{sev}</span><br>"
                f"<span class='badge badge-pat'>{pat}</span></td>"
                f"<td><span class='badge'>{cert}</span> <span class='badge'>{mat}</span>{human_tag}</td>"
                f"<td><code>{esc(f['location'])}</code></td>"
                f"<td>{ev_html}</td>"
                f"<td><code>{esc(f['finding_id'])}</code></td>"
                "</tr>"
            )
        return (
            "<table><thead><tr>"
            "<th>Regla / Capa</th><th>Severidad / Patrón</th><th>Certeza / Madurez</th>"
            "<th>Ubicación</th><th>Evidencia verificable</th><th>ID estable</th>"
            "</tr></thead><tbody>"
            + "".join(tr_list)
            + "</tbody></table>"
        )

    def _render_appraisal() -> str:
        if not manifest.appraisal_prefill:
            return "<p class='muted'>No se cargaron escalas de evaluación crítica para este diseño o configuración.</p>"
        blocks: list[str] = []
        for scale in manifest.appraisal_prefill:
            rows_html: list[str] = []
            for item in scale.get("items", []):
                page_str = f"pág. {item['page']}" if item.get("page") else "—"
                excerpt_str = esc(item["excerpt"]) if item.get("excerpt") else "—"
                rows_html.append(
                    "<tr>"
                    f"<td><code>{esc(item['item_id'])}</code></td>"
                    f"<td>{esc(item['question'])}</td>"
                    f"<td>{esc(item['verifiability'])}</td>"
                    f"<td><strong>{esc(item['status'])}</strong></td>"
                    f"<td>{esc(page_str)}</td>"
                    f"<td>{excerpt_str}</td>"
                    "</tr>"
                )
            blocks.append(
                f"<h3>{esc(scale['scale_name'])} (<code>{esc(scale['scale_id'])}</code>)</h3>"
                "<table><thead><tr>"
                "<th>Ítem</th><th>Criterio</th><th>Tipo</th><th>Estado</th><th>Página</th><th>Fragmento localizado</th>"
                "</tr></thead><tbody>"
                + "".join(rows_html)
                + "</tbody></table>"
            )
        return "".join(blocks)

    def _render_not_verified() -> str:
        if not manifest.rules_not_verified:
            nv_html = "<p class='muted'>Todas las reglas aplicables pudieron ejecutarse sin abstenciones.</p>"
        else:
            items = [
                f"<li><code>{esc(r['rule_id'])}</code> — <strong>{esc(r['reason_code'])}</strong>: {esc(r['detail'])}</li>"
                for r in manifest.rules_not_verified
            ]
            nv_html = "<ul>" + "".join(items) + "</ul>"
        na_str = ", ".join(manifest.rules_not_applicable) if manifest.rules_not_applicable else "Ninguna"
        return (
            f"{nv_html}"
            f"<p><strong>Reglas no aplicables al diseño ({esc(manifest.detected_design)}):</strong> "
            f"<code>{esc(na_str)}</code></p>"
        )

    diff_section = ""
    if diff is not None:
        diff_section = (
            "<section class='card'>"
            "<h2>Comparativa entre reenvíos (META-05)</h2>"
            f"<p>Run anterior: <code>{esc(diff.previous_run_id)}</code> → Run actual: <code>{esc(diff.current_run_id)}</code></p>"
            f"<ul>"
            f"<li><strong>Resueltos:</strong> {len(diff.resolved)}</li>"
            f"<li><strong>Persistentes:</strong> {len(diff.persisting)}</li>"
            f"<li><strong>Nuevos:</strong> {len(diff.new)}</li>"
            f"</ul></section>"
        )

    methods_citation = build_methods_citation(manifest)

    triage_css = {
        "LIMPIO_O_MENOR": "triage-clean",
        "REVISION_METODOLOGICA_REQUERIDA": "triage-review",
        "ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD": "triage-high",
    }.get(manifest.triage_level, "triage-review")

    return (
        "<!DOCTYPE html>\n"
        "<html lang='es'>\n"
        "<head>\n"
        "<meta charset='utf-8'>\n"
        f"<meta http-equiv='Content-Security-Policy' content=\"{REPORT_CSP_HEADER}\">\n"
        f"<title>Reporte de Meta-Auditoría — {esc(manifest.run_id)}</title>\n"
        "<style>\n"
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.5;color:#1b2430;background:#f5f7fa;margin:0;padding:24px;}\n"
        ".container{max-width:1180px;margin:0 auto;}\n"
        ".card{background:#fff;border:1px solid #d9e1ec;border-radius:10px;padding:20px;margin-bottom:20px;}\n"
        "h1,h2,h3{margin-top:0;color:#0f172a;}\n"
        "table{width:100%;border-collapse:collapse;margin-top:10px;font-size:0.9rem;}\n"
        "th,td{border:1px solid #d9e1ec;padding:8px 10px;text-align:left;vertical-align:top;}\n"
        "th{background:#eef2f7;}\n"
        "code{background:#f1f5f9;padding:1px 4px;border-radius:4px;font-size:0.86em;}\n"
        ".badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:0.75rem;font-weight:600;background:#e2e8f0;color:#1e293b;}\n"
        ".badge-critico{background:#fee2e2;color:#991b1b;}\n"
        ".badge-advertencia{background:#fef3c7;color:#92400e;}\n"
        ".badge-informativo{background:#dbeafe;color:#1e40af;}\n"
        ".badge-heur{background:#f3e8ff;color:#6b21a8;}\n"
        ".badge-pat{background:#f1f5f9;color:#334155;margin-top:4px;}\n"
        ".triage-box{padding:12px 16px;border-radius:8px;font-weight:700;display:inline-block;}\n"
        ".triage-clean{background:#dcfce7;color:#166534;}\n"
        ".triage-review{background:#fef3c7;color:#92400e;}\n"
        ".triage-high{background:#fee2e2;color:#991b1b;}\n"
        ".muted{color:#64748b;}\n"
        ".disclaimer{background:#fff7ed;border-left:4px solid #c2410c;padding:14px;}\n"
        ".citation-box{background:#f8fafc;border:1px dashed #94a3b8;padding:14px;}\n"
        ".side-by-side{display:grid;grid-template-columns:1fr 1fr;gap:10px;}\n"
        ".side-by-side div{background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:8px;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<div class='container'>\n"
        "<section class='card'>\n"
        f"<h1>Health Integrity Metaudit — Reporte Técnico ({esc(manifest.app_version)})</h1>\n"
        f"<p><strong>Run ID:</strong> <code>{esc(manifest.run_id)}</code> · "
        f"<strong>Modo:</strong> <code>{esc(manifest.mode)}</code> · "
        f"<strong>Diseño detectado (ING-01):</strong> <code>{esc(manifest.detected_design)}</code> · "
        f"<strong>Idioma:</strong> <code>{esc(manifest.detected_language)}</code> · "
        f"<strong>Entradas inmutables (META-04):</strong> <code>{esc(str(manifest.meta_04_inputs_unchanged))}</code></p>\n"
        f"<div class='triage-box {triage_css}'>Triage editorial: {esc(manifest.triage_level)}</div>\n"
        "<p class='muted'>El nivel de triage orienta la revisión editorial; nunca constituye prueba ni acusación legal de mala conducta científica. "
        "Este informe es estrictamente diagnóstico y no propone reescrituras ni correcciones (META-04).</p>\n"
        f"<p><strong>Conteo por severidad:</strong> "
        f"CRITICO={esc(manifest.counts_by_severity.get('CRITICO', 0))}, "
        f"ADVERTENCIA={esc(manifest.counts_by_severity.get('ADVERTENCIA', 0))}, "
        f"INFORMATIVO={esc(manifest.counts_by_severity.get('INFORMATIVO', 0))}</p>\n"
        "</section>\n"
        "<section class='card'>\n"
        "<h2>1. Hallazgos Determinísticos (DET) — Reglas STABLE</h2>\n"
        f"{_render_findings_table(stable_det, 'No se registraron hallazgos determinísticos en reglas STABLE.')}\n"
        "</section>\n"
        "<section class='card'>\n"
        "<h2>2. Hallazgos Experimentales (EXPERIMENTAL) y Heurísticos (HEUR — VERIFICACIÓN HUMANA)</h2>\n"
        "<p class='muted'>Las reglas EXPERIMENTAL y HEUR requieren verificación experta humana y nunca disparan ALTA_PRIORIDAD por sí solas.</p>\n"
        f"{_render_findings_table(exp_or_heur, 'No se registraron hallazgos experimentales ni heurísticos.')}\n"
        "</section>\n"
        f"{diff_section}\n"
        "<section class='card'>\n"
        "<h2>3. Pre-ficha asistida de evaluación crítica (sin puntajes automáticos)</h2>\n"
        "<p class='muted'>Carga diferida según el diseño detectado. Los ítems de juicio humano no se califican automáticamente ni afectan el triage.</p>\n"
        f"{_render_appraisal()}\n"
        "</section>\n"
        "<section class='card'>\n"
        "<h2>4. Incertidumbre y qué NO pudo verificar esta auditoría (META-03)</h2>\n"
        f"{_render_not_verified()}\n"
        "</section>\n"
        "<section class='card disclaimer'>\n"
        "<h2>Exención de responsabilidad (AS IS)</h2>\n"
        "<p>Herramienta técnica de apoyo entregada 'tal cual' (AS IS), sin garantías de ningún tipo. "
        "No sustituye el criterio humano, editorial ni institucional, y el autor no asume responsabilidad por decisiones tomadas a partir de sus resultados.</p>\n"
        "</section>\n"
        "<section class='card citation-box'>\n"
        "<h2>Citación obligatoria y párrafo listo para Métodos / Agradecimientos</h2>\n"
        f"<p><strong>Cita breve:</strong> <code>Auditado con {esc(APP_NAME)} v{esc(__version__)} — {esc(get_citation_identifier())}</code></p>\n"
        f"<p><strong>Párrafo sugerido para Métodos/Agradecimientos:</strong> {esc(methods_citation)}</p>\n"
        "</section>\n"
        "</div>\n"
        "</body>\n"
        "</html>\n"
    )


def write_audit_outputs(
    *,
    out_root: Path,
    manifest: AuditManifest,
    diff: ResubmissionDiff | None = None,
) -> Path:
    """Escribe reporte_autor.html, resubmission_diff.json (si aplica) y audit_manifest.json con SHA-256."""
    run_dir = out_root / manifest.run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    html_content = render_html_report(manifest, diff)
    html_bytes = html_content.encode("utf-8")
    html_path = run_dir / "reporte_autor.html"
    html_path.write_bytes(html_bytes)
    manifest.output_files_sha256["reporte_autor.html"] = sha256_bytes(html_bytes)

    # Registrar SEC-05 solo tras renderizar reporte_autor.html con escape estricto y cabecera CSP verificada
    if REPORT_CSP_HEADER in html_content and "<script" not in html_content.lower():
        manifest.rules_executed = sorted(set(manifest.rules_executed) | {"SEC-05"})
        manifest.rules_passed = sorted(set(manifest.rules_passed) | {"SEC-05"})

    if diff is not None:
        diff_bytes = (
            json.dumps(diff.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        diff_path = run_dir / "resubmission_diff.json"
        diff_path.write_bytes(diff_bytes)
        manifest.output_files_sha256["resubmission_diff.json"] = sha256_bytes(diff_bytes)

    manifest_bytes = (
        json.dumps(manifest.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    manifest_path = run_dir / "audit_manifest.json"
    manifest_path.write_bytes(manifest_bytes)

    return run_dir
