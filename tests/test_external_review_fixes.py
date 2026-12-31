"""Pruebas de regresión para los 5 bloques de correcciones de la revisión externa de main."""

from __future__ import annotations

import json
import struct
import tomllib
import zipfile
from pathlib import Path

import pytest

from health_audit import REPO_URL, ZENODO_DOI, get_citation_identifier
from health_audit.cli import run_audit
from health_audit.ingest.security import SafeHttpClient, SecurityError, validate_zip_safety
from health_audit.manifest import load_catalog_manifest
from health_audit.paths import get_resources_dir
from health_audit.reporting.builder import build_methods_citation

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. Catálogos en src/health_audit/resources/
# ---------------------------------------------------------------------------

def test_catalogs_clean_honest_and_sha256_verified() -> None:
    """Verifica ausencia de registros sintéticos, registro ICLAC v14 completo y SHA-256 válidos."""
    res_dir = get_resources_dir()
    catalogs, _ = load_catalog_manifest()
    by_name = {c["name"]: c for c in catalogs}

    assert set(by_name.keys()) == {"iclac_snapshot", "retraction_watch_snapshot", "tortured_phrases"}
    assert all(c["sha256_verified"] is True for c in catalogs)

    # 1a. retraction_watch_snapshot: sin registros sintéticos (Fabricator / 10.1001/jama.2013.281053)
    rw_raw = (res_dir / "retraction_watch_snapshot.json").read_text(encoding="utf-8")
    assert "10.1001/jama.2013.281053" not in rw_raw
    assert "Fabricator" not in rw_raw
    rw = json.loads(rw_raw)
    assert rw["metadata"]["scope"] == "curated-seed"
    assert "curated-seed" in rw["metadata"]["version"]
    assert rw["metadata"]["record_count"] == len(rw["records"])
    assert "--online" in rw["metadata"]["coverage_note"]
    assert by_name["retraction_watch_snapshot"]["scope"] == "curated-seed"

    # 1b. iclac_snapshot: registro público ICLAC v14 completo (>= 500 líneas, Tabla 1 y Tabla 2)
    iclac = json.loads((res_dir / "iclac_snapshot.json").read_text(encoding="utf-8"))
    assert iclac["metadata"]["scope"] == "full-public-register"
    assert iclac["metadata"]["record_count"] == len(iclac["cell_lines"])
    assert len(iclac["cell_lines"]) >= 500
    assert iclac["metadata"]["table1_count"] >= 500
    assert iclac["metadata"]["table2_count"] >= 40
    assert by_name["iclac_snapshot"]["record_count"] == len(iclac["cell_lines"])

    # 1c. tortured_phrases: etiquetado honestamente como curated-seed
    tp = json.loads((res_dir / "tortured_phrases.json").read_text(encoding="utf-8"))
    assert tp["metadata"]["scope"] == "curated-seed"
    assert tp["metadata"]["record_count"] == len(tp["phrases"])
    assert by_name["tortured_phrases"]["scope"] == "curated-seed"


def test_iclac_v14_disambiguation_avoids_false_positives_on_years_and_clinical_acronyms(tmp_path: Path) -> None:
    """Asegura que el catálogo completo ICLAC v14 no dispare falsos BIO-01 con años (2008) o siglas clínicas (AKI, DAPT, CO)."""
    ms = tmp_path / "lab_clean.md"
    ms.write_text(
        "# Experimental Biomarker Assay in Acute Kidney Injury (AKI)\n\n"
        "Authors: Lab Group\nAffiliation: University Lab\n\n"
        "## Abstract\n"
        "We evaluated Western blot and RT-PCR expression in primary mouse hepatocytes (IACUC-2025-09). "
        "Patients with AKI receiving DAPT and CO monitoring in 2008 and 1483 samples were referenced for context.\n\n"
        "## Methods\n"
        "Primary wild-type HEK293T cells were cultured in vitro. IACUC ethics approval was obtained. "
        "Funding: Public grant. Conflict of interest: None.\n\n"
        "## Results\n"
        "Expression increased 1.8-fold (p = 0.02).\n\n"
        "## References\n"
        "1. Author A (2008). AKI mechanisms. Kidney Int. doi: 10.1038/ki.2008.1.\n",
        encoding="utf-8",
    )
    manifest, _ = run_audit(input_path=ms, out_dir=tmp_path / "out_clean_lab", fixed_timestamp="2026-01-01T00:00:00Z")
    bio01 = [f for f in manifest.findings if f["rule_id"] == "BIO-01"]
    assert bio01 == [], f"Falsos positivos BIO-01 inesperados: {bio01}"


# ---------------------------------------------------------------------------
# 2. Cita Zenodo con fallback a URL del repositorio sin eliminar .zenodo.json / CITATION.cff
# ---------------------------------------------------------------------------

def test_zenodo_pending_citation_fallback_uses_repo_url(tmp_path: Path) -> None:
    """Cuando ZENODO_DOI contiene PENDING, la cita imprime la URL oficial del repo y mantiene .zenodo.json/CITATION.cff."""
    assert (REPO_ROOT / ".zenodo.json").is_file()
    assert (REPO_ROOT / "CITATION.cff").is_file()
    assert "PENDING" in ZENODO_DOI

    # Fallback activo cuando contiene PENDING
    ident_pending = get_citation_identifier("10.5281/zenodo.PENDING")
    assert REPO_URL in ident_pending
    assert "PENDING" not in ident_pending

    # Cuando ya exista un DOI real, se imprime el DOI Zenodo
    ident_real = get_citation_identifier("10.5281/zenodo.12345678")
    assert ident_real == "DOI Zenodo: 10.5281/zenodo.12345678"

    # Verificar salida real en reporte HTML, borrador de correo y build_methods_citation
    ms = tmp_path / "sample.md"
    ms.write_text(
        "# Narrative Review of Preventive Screening\n\n"
        "## Abstract\nThe aim of this narrative review is to summarize screening practices.\n\n"
        "## Methods\nLiterature search in PubMed.\n\n"
        "## Discussion\nLimitations and contradictory findings are noted.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None.\n\n"
        "## References\n1. Smith J (2023). Overview. J Med. doi: 10.1000/abc.\n",
        encoding="utf-8",
    )
    manifest, run_dir = run_audit(input_path=ms, out_dir=tmp_path / "out_cite", fixed_timestamp="2026-01-01T00:00:00Z")

    citation = build_methods_citation(manifest)
    html_text = (run_dir / "reporte_autor.html").read_text(encoding="utf-8")
    email_text = (run_dir / "email_draft.txt").read_text(encoding="utf-8")

    for text in (citation, html_text, email_text):
        assert REPO_URL in text
        assert "zenodo.PENDING" not in text


# ---------------------------------------------------------------------------
# 3. Triage RED-01 y RED-02: nunca escalar a exit=3
# ---------------------------------------------------------------------------

def test_red01_and_red02_never_escalate_to_exit_3(tmp_path: Path) -> None:
    """Una frase torturada aislada o un resto de plantilla IA jamás deben escalar a exit=3 (ALTA_PRIORIDAD)."""
    ms = tmp_path / "isolated_red.md"
    ms.write_text(
        "# Narrative Review of Diagnostic Workflows\n\n"
        "## Abstract\n"
        "The aim of this narrative review is to compare bosom peril screening pathways.\n\n"
        "## Methods\n"
        "Literature search in PubMed and Scopus [insert citation] between 2020 and 2025.\n\n"
        "## Discussion\n"
        "Limitations and contradictory results are reviewed.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None.\n\n"
        "## References\n1. Doe J (2024). Screening review. J Med. doi: 10.1000/xyz.\n",
        encoding="utf-8",
    )
    manifest, _ = run_audit(input_path=ms, out_dir=tmp_path / "out_red", fixed_timestamp="2026-01-01T00:00:00Z")
    red01 = [f for f in manifest.findings if f["rule_id"] == "RED-01"]
    red02 = [f for f in manifest.findings if f["rule_id"] == "RED-02"]
    assert len(red01) >= 1 and all(
        f["severity"] == "ADVERTENCIA"
        and f["maturity"] == "EXPERIMENTAL"
        and f["pattern_class"] == "FALLO_METODOLOGICO_O_REPORTE"
        for f in red01
    )
    assert len(red02) >= 1 and all(
        f["severity"] == "ADVERTENCIA"
        and f["maturity"] == "EXPERIMENTAL"
        and f["pattern_class"] == "FALLO_METODOLOGICO_O_REPORTE"
        for f in red02
    )
    assert manifest.exit_code != 3
    assert manifest.triage_level != "ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD"


# ---------------------------------------------------------------------------
# 4. Seguridad y trazabilidad (SafeHttpClient proxies, ZIP chunk check, SEC-02/03/05)
# ---------------------------------------------------------------------------

def test_safe_http_client_disables_environment_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    """SafeHttpClient debe desactivar proxies del entorno (trust_env=False y proxies={http:None, https:None})."""
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:8888")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8888")
    session = SafeHttpClient._build_session()
    try:
        assert session.trust_env is False
        assert session.proxies == {"http": None, "https": None}
    finally:
        session.close()


def test_validate_zip_safety_catches_spoofed_zipinfo_file_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bloquea zip-bombs con ZipInfo.file_size falsificado y verifica el límite leyendo bytes reales por chunks."""
    z_spoof = tmp_path / "spoofed_size.zip"
    payload = b"0" * (2 * 1024 * 1024)  # 2 MB reales (se comprime a ~2 KB)
    with zipfile.ZipFile(z_spoof, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("payload.xml", payload)

    # 1. Parchear uncompressed_size en cabeceras binarias ZIP (LFH + CDH) a 16 bytes:
    #    debe bloquearse siempre con SecurityError (SEC-04), ya sea por Zip bomb o BadZipFile/CRC.
    raw = bytearray(z_spoof.read_bytes())
    fake_size_le = struct.pack("<I", 16)
    lfh_pos = raw.index(b"PK\x03\x04")
    cdh_pos = raw.index(b"PK\x01\x02")
    raw[lfh_pos + 22 : lfh_pos + 26] = fake_size_le
    raw[cdh_pos + 24 : cdh_pos + 28] = fake_size_le
    z_spoof.write_bytes(bytes(raw))

    with zipfile.ZipFile(z_spoof, "r") as zf:
        assert zf.getinfo("payload.xml").file_size == 16

    with pytest.raises(SecurityError, match="SEC-04"):
        validate_zip_safety(z_spoof, max_ratio=5000.0, max_uncompressed_mb=1.0)

    # 2. Verificar directamente el conteo por chunks cuando ZipInfo.file_size miente (reporta 16 B)
    #    pero el stream descomprimido entrega 1.5 MB reales (superando max_uncompressed_mb=1.0).
    import io

    z_real = tmp_path / "chunk_stream.zip"
    with zipfile.ZipFile(z_real, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("doc.xml", b"X" * 16)

    real_open = zipfile.ZipFile.open

    def _spoofed_open(self: zipfile.ZipFile, name: zipfile.ZipInfo | str, mode: str = "r", *args: object, **kwargs: object) -> object:
        if mode == "r":
            return io.BytesIO(b"A" * int(1.5 * 1024 * 1024))
        return real_open(self, name, mode, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(zipfile.ZipFile, "open", _spoofed_open)
    with pytest.raises(SecurityError, match="bytes descomprimidos reales"):
        validate_zip_safety(z_real, max_ratio=1_000_000.0, max_uncompressed_mb=1.0)


def test_sec02_sec03_sec05_recorded_only_when_actually_executed(tmp_path: Path) -> None:
    """Verifica registro honesto de SEC-02, SEC-03 y SEC-05 (sin marcar SEC-02 como passed en --online sin consultas HTTP)."""
    # Manuscrito sin DOIs ni ORCIDs (en --online no ejecuta ninguna petición HTTP externa)
    ms_no_net = tmp_path / "no_identifiers.md"
    ms_no_net.write_text(
        "# Narrative Review Without External Identifiers\n\n"
        "## Abstract\nThe aim of this narrative review is to summarize local clinical protocols.\n\n"
        "## Methods\nLiterature search in PubMed.\n\n"
        "## Discussion\nLimitations and contradictory findings are discussed.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None.\n",
        encoding="utf-8",
    )

    m_online_idle, run_dir_online = run_audit(
        input_path=ms_no_net,
        out_dir=tmp_path / "out_online_idle",
        online=True,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    nv_rules = {item["rule_id"]: item["reason_code"] for item in m_online_idle.rules_not_verified}
    assert "SEC-02" not in m_online_idle.rules_passed
    assert nv_rules.get("SEC-02") == "SIN_CONSULTAS_HTTP_EXTERNAS"
    # SEC-03 y SEC-05 sí se ejecutaron y verificaron (workspace limpio + HTML renderizado con CSP)
    assert "SEC-03" in m_online_idle.rules_passed
    assert "SEC-05" in m_online_idle.rules_passed
    saved_manifest = json.loads((run_dir_online / "audit_manifest.json").read_text(encoding="utf-8"))
    assert "SEC-05" in saved_manifest["rules_passed"]

    # En modo --offline, SEC-02 sí verifica bloqueo de egreso cero
    m_offline, _ = run_audit(
        input_path=ms_no_net,
        out_dir=tmp_path / "out_offline",
        online=False,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert "SEC-02" in m_offline.rules_passed
    assert "SEC-03" in m_offline.rules_passed
    assert "SEC-05" in m_offline.rules_passed


# ---------------------------------------------------------------------------
# 5. Honestidad de madurez y fallo de CI en run_benchmark.py
# ---------------------------------------------------------------------------

def test_pyproject_beta_classifier_and_benchmark_exit_guard() -> None:
    """Confirma Development Status :: 4 - Beta y guarda de salida != 0 en run_benchmark.py."""
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    classifiers = pyproject["project"]["classifiers"]
    assert "Development Status :: 4 - Beta" in classifiers
    assert "Development Status :: 5 - Production/Stable" not in classifiers

    bench_src = (REPO_ROOT / "tests" / "benchmark_gold_standard" / "run_benchmark.py").read_text(encoding="utf-8")
    assert 'negative_false_critical_count"] > 0' in bench_src
    assert "raise SystemExit(1)" in bench_src


def test_ref02a_offline_without_seed_hit_goes_to_rules_not_verified(tmp_path: Path) -> None:
    """En modo --offline sin hit contra la semilla local, REF-02a debe ir a rules_not_verified (OFFLINE_CURATED_SEED_ONLY)."""
    ms = tmp_path / "offline_clean_refs.md"
    ms.write_text(
        "# Narrative Review of Clinical Biomarkers\n\n"
        "## Abstract\nThe aim of this narrative review is to summarize clinical biomarkers.\n\n"
        "## Methods\nLiterature search in PubMed.\n\n"
        "## Discussion\nLimitations and contradictory findings are discussed.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None.\n\n"
        "## References\n"
        "1. Smith J (2023). Standard clinical biomarkers. J Med. doi: 10.1000/normal2023.\n",
        encoding="utf-8",
    )
    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_ref02a_offline",
        online=False,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert "REF-02a" not in manifest.rules_passed
    nv_by_rule = {item["rule_id"]: item for item in manifest.rules_not_verified}
    assert "REF-02a" in nv_by_rule
    assert nv_by_rule["REF-02a"]["reason_code"] == "OFFLINE_CURATED_SEED_ONLY"


def test_grimmer_docstring_reflects_floating_point_approximation() -> None:
    """El docstring de grimmer_test no debe afirmar exactitud simbólica y debe indicar punto flotante."""
    from health_audit.checks.statistics import grimmer_test

    doc = (grimmer_test.__doc__ or "").lower()
    assert "exacto" not in doc
    assert "float" in doc or "punto flotante" in doc
