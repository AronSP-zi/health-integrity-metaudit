"""Generador de borrador de correo al investigador y envío SMTP opt-in (META-04, --dry-run por defecto)."""

from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from health_audit import APP_NAME, __version__, get_citation_identifier


def render_email_draft(manifest_dict: dict[str, Any]) -> str:
    """Genera email_draft.txt enumerando únicamente anomalías objetivas (sin proponer soluciones ni reescrituras)."""
    run_id = manifest_dict.get("run_id", "")
    triage = manifest_dict.get("triage_level", "")
    design = manifest_dict.get("detected_design", "")
    findings = [
        f
        for f in manifest_dict.get("findings", [])
        if f.get("severity") in ("CRITICO", "ADVERTENCIA")
    ]
    not_verified = manifest_dict.get("rules_not_verified", [])

    lines: list[str] = [
        f"Asunto: Reporte técnico de verificación pre-revisión por pares (Run ID: {run_id})",
        "",
        "Estimado/a autor/a,",
        "",
        "Se adjunta el resumen diagnóstico automatizado previo a la revisión por pares.",
        f"- Nivel de triage editorial: {triage}",
        f"- Diseño detectado (ING-01): {design}",
        f"- Hallazgos reportables (CRITICO/ADVERTENCIA): {len(findings)}",
        "",
        "1. Hallazgos detectados (diagnóstico objetivo sin propuestas de corrección — META-04):",
    ]

    if not findings:
        lines.append("   No se detectaron hallazgos CRITICO ni ADVERTENCIA en las reglas ejecutadas.")
    else:
        for idx, f in enumerate(findings, start=1):
            lines.append(
                f"   {idx}. [{f['rule_id']} | {f['severity']} | {f['pattern_class']} | {f['certainty']}/{f['maturity']}] "
                f"Ubicación: {f['location']} — Evidencia: {f['evidence']}"
            )

    lines.extend(
        [
            "",
            "2. Alcance no verificado por esta auditoría (META-03):",
        ]
    )
    if not not_verified:
        lines.append("   Todas las reglas aplicables pudieron ejecutarse.")
    else:
        for nv in not_verified:
            lines.append(f"   - {nv['rule_id']} ({nv['reason_code']}): {nv['detail']}")

    lines.extend(
        [
            "",
            "Aviso legal: Esta herramienta técnica se entrega 'tal cual' (AS IS), no sustituye el criterio editorial "
            "humano y ningún hallazgo constituye acusación legal de mala conducta científica.",
            f"Auditado con {APP_NAME} v{__version__} — {get_citation_identifier()}",
            "",
        ]
    )
    return "\n".join(lines)


def write_or_send_email(
    *,
    manifest_dict: dict[str, Any],
    out_dir: Path,
    send: bool = False,
) -> Path:
    """Escribe email_draft.txt en modo --dry-run (por defecto). Solo envía SMTP si send=True y existen credenciales."""
    out_dir.mkdir(parents=True, exist_ok=True)
    draft_text = render_email_draft(manifest_dict)
    draft_path = out_dir / "email_draft.txt"
    draft_path.write_text(draft_text, encoding="utf-8")

    if not send:
        return draft_path

    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASSWORD", "").strip()
    smtp_from = os.environ.get("SMTP_FROM", "").strip()
    smtp_to = os.environ.get("SMTP_TO", "").strip()

    if not all([smtp_host, smtp_user, smtp_pass, smtp_from, smtp_to]):
        raise RuntimeError(
            "El envío SMTP (--send) requiere definir SMTP_HOST, SMTP_USER, SMTP_PASSWORD, SMTP_FROM y SMTP_TO."
        )

    msg = EmailMessage()
    msg["Subject"] = f"Reporte técnico pre-revisión por pares (Run ID: {manifest_dict.get('run_id', '')})"
    msg["From"] = smtp_from
    msg["To"] = smtp_to
    msg.set_content(draft_text)

    with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
        server.starttls()
        server.login(smtp_user, smtp_pass)
        server.send_message(msg)

    return draft_path
