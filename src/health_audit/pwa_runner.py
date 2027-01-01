"""Orquestador 100 % local en memoria/WASM para el perfil PWA-Core (Pyodide sin PyMuPDF ni OpenCV)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from health_audit.cli import run_audit
from health_audit.ingest.security import EphemeralWorkspace, SecurityError
from health_audit.reporting.builder import build_methods_citation

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._\- ()]+$")


def _sanitize_upload_filename(raw_name: str) -> str:
    """Valida nombre de archivo provisto por navegador bloqueando traversal y rutas absolutas."""
    cleaned = raw_name.replace("\\", "/").strip()
    if not cleaned or cleaned.startswith("/") or ".." in Path(cleaned).parts:
        raise SecurityError("SEC-04", f"Nombre de archivo rechazado por seguridad: {raw_name!r}")
    base = Path(cleaned).name
    if not base or base in (".", ".."):
        raise SecurityError("SEC-04", f"Nombre de archivo inválido: {raw_name!r}")
    # Normalizar caracteres no ASCII o inusuales preservando extensión
    if not _SAFE_NAME_RE.match(base):
        stem = re.sub(r"[^A-Za-z0-9._\-]", "_", Path(base).stem)[:80] or "archivo"
        suffix = re.sub(r"[^A-Za-z0-9.]", "", Path(base).suffix)[:12]
        base = f"{stem}{suffix}"
    return base


def run_pwa_audit(
    files: dict[str, bytes],
    *,
    lang: str = "auto",
    appraisal_scale: str = "auto",
    enable_heuristics: bool = False,
    fixed_timestamp: str | None = None,
    max_size_mb: int = 50,
    rw_index_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Ejecuta el perfil PWA-Core 100 % local sobre archivos en memoria (zero-upload).

    - Fuerza `profile="pwa-core"`, `online=False`, `prefer_pypdf=True`, sin OpenCV ni sandbox.
    - Si se provee `rw_index_bytes` (p. ej. `rw_index.json.gz` servido por GitHub Pages), carga
      el índice ampliado de Retraction Watch en un workspace efímero separado (fallback seguro si falta).
    - Marca explícitamente en `rules_not_verified` las reglas exclusivas de `Desktop-Full`
      (`IMG-02`, `IMG-03`, `IMG-07`, `CLM-02a`/`CLM-02b` / `--verify-citations-fulltext`, `REP-05`).
    """
    if not files:
        raise ValueError("Debe seleccionar al menos un archivo (PDF, DOCX, TXT, MD o CSV).")

    total_bytes = sum(len(data) for data in files.values())
    if total_bytes > max_size_mb * 1024 * 1024:
        raise SecurityError(
            "SEC-04",
            f"El paquete cargado ({total_bytes / (1024 * 1024):.1f} MB) excede el límite de {max_size_mb} MB.",
        )

    with (
        EphemeralWorkspace(prefix="pwa_in_") as in_dir,
        EphemeralWorkspace(prefix="pwa_out_") as out_dir,
        EphemeralWorkspace(prefix="pwa_rw_") as rw_dir,
    ):
        written_paths: list[Path] = []
        used_names: set[str] = set()
        for raw_name in sorted(files.keys()):
            safe_name = _sanitize_upload_filename(raw_name)
            if safe_name in used_names:
                stem = Path(safe_name).stem
                suffix = Path(safe_name).suffix
                idx = 2
                while f"{stem}_{idx}{suffix}" in used_names:
                    idx += 1
                safe_name = f"{stem}_{idx}{suffix}"
            used_names.add(safe_name)
            dest = in_dir / safe_name
            dest.write_bytes(bytes(files[raw_name]))
            written_paths.append(dest)

        rw_index_path: Path | None = None
        if rw_index_bytes:
            raw_rw = bytes(rw_index_bytes)
            rw_filename = "rw_index.json.gz" if raw_rw[:2] == b"\x1f\x8b" else "rw_index.json"
            rw_index_path = rw_dir / rw_filename
            rw_index_path.write_bytes(raw_rw)

        input_target = written_paths[0] if len(written_paths) == 1 else in_dir

        manifest, run_dir = run_audit(
            input_path=input_target,
            out_dir=out_dir,
            online=False,
            verify_citations_fulltext=False,
            enable_heuristics=enable_heuristics,
            run_sandbox=False,
            appraisal_scale=appraisal_scale,
            lang=lang,
            fixed_timestamp=fixed_timestamp,
            generate_email_draft=True,
            max_size_mb=max_size_mb,
            prefer_pypdf=True,
            profile="pwa-core",
            rw_index_path=rw_index_path,
        )

        report_html = (run_dir / "reporte_autor.html").read_text(encoding="utf-8")
        manifest_json = (run_dir / "audit_manifest.json").read_text(encoding="utf-8")
        email_path = run_dir / "email_draft.txt"
        email_draft = email_path.read_text(encoding="utf-8") if email_path.exists() else ""

        return {
            "manifest": manifest.to_dict(),
            "manifest_json": manifest_json,
            "report_html": report_html,
            "email_draft": email_draft,
            "methods_citation": build_methods_citation(manifest),
            "exit_code": manifest.exit_code,
        }


def run_pwa_audit_json(
    files: dict[str, bytes],
    *,
    lang: str = "auto",
    appraisal_scale: str = "auto",
    enable_heuristics: bool = False,
    fixed_timestamp: str | None = None,
    rw_index_bytes: bytes | None = None,
) -> str:
    """Wrapper para Pyodide que devuelve la respuesta serializada en JSON UTF-8."""
    result = run_pwa_audit(
        files,
        lang=lang,
        appraisal_scale=appraisal_scale,
        enable_heuristics=enable_heuristics,
        fixed_timestamp=fixed_timestamp,
        rw_index_bytes=rw_index_bytes,
    )
    return json.dumps(result, ensure_ascii=False)
