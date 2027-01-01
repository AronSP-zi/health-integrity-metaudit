"""Pruebas del Bloque 3 (v1.0.0): empaquetado, paths PyInstaller, perfil PWA-Core (sin cv2/pymupdf) y workflows YAML."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest
import yaml
from PIL import Image

from health_audit import __version__
from health_audit.ingest.security import SecurityError
from health_audit.manifest import load_catalog_manifest, load_config
from health_audit.paths import get_checklists_dir, get_config_path, get_resources_dir
from health_audit.pwa_runner import run_pwa_audit, run_pwa_audit_json

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_sample_pdf_bytes() -> bytes:
    """Genera un PDF real multipágina con texto e imagen raster antes de simular entorno PWA sin PyMuPDF."""
    import pymupdf

    doc = pymupdf.open()
    page = doc.new_page()
    text = (
        "Randomized Controlled Trial of Exercise Intervention\n"
        "Author: Maria Lopez, ORCID: 0000-0002-1825-0097\n"
        "Abstract\n"
        "We enrolled 100 patients randomized into two arms (n = 50 each).\n"
        "Methods\n"
        "Randomized double-blind trial registered at NCT01234567 with ethics approval IRB-2025-11.\n"
        "Funding: Public grant. Conflict of interest: None declared.\n"
        "Results\n"
        "Primary outcome showed t(98) = 2.45, p = 0.016. Figure 1 (n = 50) illustrates scores.\n"
        "Discussion\n"
        "Limitations include single-center recruitment.\n"
        "References\n"
        "1. Smith J. Exercise trial outcomes. J Health. 2023;15:10-20. doi:10.1000/xyz123\n"
    )
    page.insert_text((50, 60), text, fontsize=10)

    # Incrustar una imagen raster 140x140 con textura para verificar extracción pypdf en PWA-Core
    img = Image.new("RGB", (140, 140))
    px = img.load()
    for y in range(140):
        for x in range(140):
            px[x, y] = ((x * 3) % 256, (y * 5) % 256, ((x + y) * 2) % 256)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    page.insert_image(pymupdf.Rect(50, 320, 190, 460), stream=buf.getvalue())

    raw = doc.tobytes()
    doc.close()
    return raw


def test_version_1_0_0_synchronized_across_metadata() -> None:
    """Verifica sincronización exacta de versión 1.0.0 en código, pyproject.toml, CITATION.cff, .zenodo.json y config."""
    assert __version__ == "1.0.0"

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.0.0"

    citation = yaml.safe_load((REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    assert str(citation["version"]) == "1.0.0"

    zenodo = json.loads((REPO_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    assert str(zenodo["version"]) == "1.0.0"

    cfg, _ = load_config()
    assert str(cfg["app_version"]) == "1.0.0"


def test_paths_pyinstaller_meipass_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Simula ejecución congelada con PyInstaller (sys._MEIPASS) y valida carga de config, catálogos y checklists."""
    fake_meipass = tmp_path / "_MEIPASS"
    target_pkg = fake_meipass / "health_audit"
    shutil.copytree(REPO_ROOT / "src" / "health_audit" / "config", target_pkg / "config")
    shutil.copytree(REPO_ROOT / "src" / "health_audit" / "resources", target_pkg / "resources")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_meipass), raising=False)

    assert get_config_path() == target_pkg / "config" / "default_thresholds.yaml"
    assert get_resources_dir() == target_pkg / "resources"
    assert get_checklists_dir() == target_pkg / "resources" / "appraisal_checklists"

    cfg, cfg_sha = load_config()
    assert cfg["app_version"] == "1.0.0"
    assert len(cfg_sha) == 64

    catalogs, cat_sha = load_catalog_manifest()
    assert len(catalogs) >= 3
    assert all(c["sha256_verified"] for c in catalogs)
    assert len(cat_sha) == 64


def test_pwa_core_runs_without_opencv_or_pymupdf(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ejecuta el perfil PWA-Core bloqueando cv2 y pymupdf; valida fallback pypdf y rules_not_verified explícitas."""
    pdf_bytes = _make_sample_pdf_bytes()
    csv_bytes = b"id,group,score\n1,A,12.5\n2,A,14.0\n3,B,10.2\n4,B,11.8\n"

    # Simular entorno Pyodide/WASM puro sin OpenCV ni PyMuPDF
    monkeypatch.setitem(sys.modules, "cv2", None)
    monkeypatch.setitem(sys.modules, "pymupdf", None)

    result1 = run_pwa_audit(
        {"manuscript.pdf": pdf_bytes, "data.csv": csv_bytes},
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    result2 = run_pwa_audit(
        {"manuscript.pdf": pdf_bytes, "data.csv": csv_bytes},
        fixed_timestamp="2026-01-01T00:00:00Z",
    )

    m = result1["manifest"]
    assert m["app_version"] == "1.0.0"
    assert m["mode"] == "pwa-core"
    assert m["detected_design"] == "ECA"
    assert m["meta_04_inputs_unchanged"] is True
    assert m["run_id"] == result2["manifest"]["run_id"]

    # Verificar que todas las reglas no soportadas en navegador figuran explícitamente en rules_not_verified
    nv_by_rule = {item["rule_id"]: item for item in m["rules_not_verified"]}
    for required_desktop_rule in ("IMG-02", "IMG-03", "IMG-07", "CLM-02a", "REP-05"):
        assert required_desktop_rule in nv_by_rule, f"Falta {required_desktop_rule} en rules_not_verified"
        assert nv_by_rule[required_desktop_rule]["reason_code"] == "PWA_CORE_NO_SOPORTADO_USAR_DESKTOP"
        assert "Desktop-Full" in nv_by_rule[required_desktop_rule]["detail"]

    # Verificar invariante estricta de conjuntos disjuntos
    na_set = set(m["rules_not_applicable"])
    passed_set = set(m["rules_passed"])
    nv_set = {item["rule_id"] for item in m["rules_not_verified"]}
    reportable_findings_set = {f["rule_id"] for f in m["findings"] if f["severity"] in ("CRITICO", "ADVERTENCIA")}
    assert (na_set & passed_set) == set()
    assert (na_set & nv_set) == set()
    assert (na_set & reportable_findings_set) == set()
    assert (passed_set & reportable_findings_set) == set()

    # Verificar entregables HTML, JSON, correo y cita para Métodos
    assert "<!DOCTYPE html>" in result1["report_html"]
    assert "default-src 'none'" in result1["report_html"]
    assert json.loads(result1["manifest_json"])["run_id"] == m["run_id"]
    assert "health-integrity-metaudit v1.0.0" in result1["methods_citation"]
    assert m["run_id"] in result1["methods_citation"]
    assert len(result1["email_draft"]) > 40

    # Verificar wrapper JSON directo para Pyodide
    raw_json = run_pwa_audit_json({"manuscript.pdf": pdf_bytes}, fixed_timestamp="2026-01-01T00:00:00Z")
    parsed_json = json.loads(raw_json)
    assert parsed_json["manifest"]["mode"] == "pwa-core"


def test_pwa_core_rejects_path_traversal_filename() -> None:
    """Bloquea nombres de archivo maliciosos con path traversal en run_pwa_audit."""
    with pytest.raises(SecurityError):
        run_pwa_audit({"../../etc/passwd": b"bad"})


def test_github_workflows_yaml_valid_and_complete() -> None:
    """Valida sintaxis YAML y contratos obligatorios de ci.yml, release.yml y pages.yml."""
    wf_dir = REPO_ROOT / ".github" / "workflows"

    # 1. ci.yml
    ci_raw = (wf_dir / "ci.yml").read_text(encoding="utf-8")
    ci = yaml.safe_load(ci_raw)
    assert isinstance(ci, dict) and "jobs" in ci
    py_versions = ci["jobs"]["test-and-audit"]["strategy"]["matrix"]["python-version"]
    assert "3.11" in py_versions and "3.12" in py_versions
    assert "pytest -v" in ci_raw
    assert "pip-audit" in ci_raw

    # 2. release.yml
    rel_raw = (wf_dir / "release.yml").read_text(encoding="utf-8")
    rel = yaml.safe_load(rel_raw)
    assert isinstance(rel, dict) and "jobs" in rel
    matrix_entries = rel["jobs"]["build-binaries"]["strategy"]["matrix"]["include"]
    oses = {entry["os"] for entry in matrix_entries}
    assert {"ubuntu-latest", "macos-latest", "windows-latest"} <= oses
    assert "--add-data" in rel_raw
    assert "src/health_audit/config" in rel_raw
    assert "src/health_audit/resources" in rel_raw
    assert "SHA256SUMS.txt" in rel_raw
    assert "--version" in rel_raw

    # 3. pages.yml
    pages_raw = (wf_dir / "pages.yml").read_text(encoding="utf-8")
    pages = yaml.safe_load(pages_raw)
    assert isinstance(pages, dict) and "jobs" in pages
    assert "web_pwa" in pages_raw
    assert "deploy-pages" in pages_raw
    assert "pip wheel" in pages_raw
    assert "pip download" in pages_raw
    assert "defusedxml" in pages_raw and "pypdf" in pages_raw and "python-docx" in pages_raw
    assert "manifest.json" in pages_raw
    assert "schedule:" in pages_raw and "cron:" in pages_raw
    assert "scripts/build_rw_index.py" in pages_raw
    assert "web_pwa/data" in pages_raw


def test_web_pwa_static_assets_csp_and_security() -> None:
    """Valida archivos estáticos de web_pwa/, CSP WASM, extracción local sin micropip, índice RW y ausencia de innerHTML/eval."""
    pwa_dir = REPO_ROOT / "web_pwa"
    for fname in ("index.html", "styles.css", "app.js", "manifest.webmanifest", "service-worker.js", "icon.svg"):
        assert (pwa_dir / fname).is_file(), f"Falta archivo PWA obligatorio: {fname}"

    html = (pwa_dir / "index.html").read_text(encoding="utf-8")
    assert "script-src 'self' 'wasm-unsafe-eval'" in html
    assert "connect-src 'self' https://cdn.jsdelivr.net;" in html
    assert "pypi.org" not in html
    assert "files.pythonhosted.org" not in html
    assert "object-src 'none'" in html
    assert "base-uri 'none'" in html
    assert 'sandbox=""' in html
    assert "dl-html-btn" in html and "dl-json-btn" in html and "copy-citation-btn" in html
    assert "IMG-02" in html and "REP-05" in html and "--verify-citations-fulltext" in html

    manifest = json.loads((pwa_dir / "manifest.webmanifest").read_text(encoding="utf-8"))
    assert manifest["display"] == "standalone"
    assert manifest["start_url"] == "./index.html"
    assert len(manifest["icons"]) >= 1

    js = (pwa_dir / "app.js").read_text(encoding="utf-8")
    assert "loadPyodide" in js
    assert "sha384-rm4QcPMX69sqmX2kWiJa3BF02sgdJkVyATWkw5NHAxBUAvmLXhToWZYaP2wCcyEe" in js
    assert "script.integrity = integrity" in js
    assert 'script.crossOrigin = "anonymous"' in js
    assert '"lxml"' in js and '"requests"' in js and '"pyyaml"' in js
    assert "micropip" not in js
    assert "./wheels/manifest.json" in js
    assert "./data/rw_index.json.gz" in js
    assert "zipfile.ZipFile" in js
    assert 'sysconfig.get_path("purelib")' in js
    assert "importlib.invalidate_caches()" in js
    assert "run_pwa_audit_json" in js
    assert "innerHTML" not in js
    assert "eval(" not in js
    assert "pymupdf" not in js
    assert "opencv" not in js

    sw = (pwa_dir / "service-worker.js").read_text(encoding="utf-8")
    assert "caches.open" in sw and "index.html" in sw
    assert "v1.0.4" in sw
    assert "skipWaiting()" in sw and "clients.claim()" in sw
    assert "/wheels/" in sw and "/data/" in sw


def test_wheel_packaging_includes_config_and_all_resources(tmp_path: Path) -> None:
    """Construye un wheel real y comprueba que empaqueta config/, resources/ y las 11 plantillas YAML."""
    wheel_dir = tmp_path / "wheels"
    wheel_dir.mkdir()
    proc = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--wheel-dir", str(wheel_dir), str(REPO_ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Error construyendo wheel:\n{proc.stdout}\n{proc.stderr}"

    wheels = list(wheel_dir.glob("health_integrity_metaudit-1.0.0-*.whl"))
    assert len(wheels) == 1, f"Se esperaba 1 wheel 1.0.0, encontrados: {wheels}"

    with zipfile.ZipFile(wheels[0], "r") as zf:
        names = set(zf.namelist())

    assert "health_audit/config/default_thresholds.yaml" in names
    assert "health_audit/resources/catalog_manifest.json" in names
    assert "health_audit/resources/retraction_watch_snapshot.json" in names
    assert "health_audit/resources/iclac_snapshot.json" in names
    assert "health_audit/resources/tortured_phrases.json" in names
    assert "health_audit/pwa_runner.py" in names
    assert "health_audit/paths.py" in names

    checklists = [n for n in names if n.startswith("health_audit/resources/appraisal_checklists/") and n.endswith(".yaml")]
    assert len(checklists) == 11, f"Se esperaban 11 plantillas YAML en el wheel, encontradas: {len(checklists)}"
    assert "health_audit/resources/appraisal_checklists/agree2.yaml" in names
