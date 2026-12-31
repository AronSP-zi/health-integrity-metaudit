"""Pruebas unitarias exhaustivas de validadores reales, estadística forense, tablas y parsers PDF/DOCX."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pymupdf
from docx import Document

from health_audit.checks.governance import (
    compare_orcid_identity,
    validate_chilean_rut,
    validate_orcid_checksum,
)
from health_audit.checks.references import (
    levenshtein_distance,
    validate_doi_syntax,
    validate_isbn,
)
from health_audit.checks.statistics import (
    check_ci_consistency,
    grim_test,
    grimmer_test,
    recalculate_p_value,
)
from health_audit.checks.tabular import run_tabular_checks
from health_audit.ingest.loader import load_package, normalize_number_str
from health_audit.manifest import load_config
from health_audit.models import (
    Certainty,
    FamilyCode,
    Maturity,
    PatternClass,
    Severity,
    TriageLevel,
    compute_triage,
    make_finding,
)


def test_orcid_iso7064_mod11_2_real_checksum() -> None:
    # ORCIDs válidos reales
    assert validate_orcid_checksum("0009-0004-7046-5564") is True
    assert validate_orcid_checksum("0000-0002-1825-0097") is True
    assert validate_orcid_checksum("0000-0001-5109-3700") is True
    assert validate_orcid_checksum("0000-0002-1694-233X") is True
    # Dígito verificador alterado -> inválido
    assert validate_orcid_checksum("0009-0004-7046-5565") is False
    assert validate_orcid_checksum("0000-0002-1825-0098") is False
    assert validate_orcid_checksum("not-an-orcid") is False


def test_chilean_rut_mod11_real_checksum() -> None:
    assert validate_chilean_rut("11.111.111-1") is True
    assert validate_chilean_rut("12.345.678-5") is True
    assert validate_chilean_rut("76.086.428-5") is True
    assert validate_chilean_rut("11.111.111-2") is False
    assert validate_chilean_rut("12.345.678-K") is False


def test_orcid_identity_hispanic_surnames_initials_and_private_profile() -> None:
    payload_public = {
        "person": {
            "name": {
                "visibility": "public",
                "given-names": {"value": "Aron Benjamín"},
                "family-name": {"value": "Salinas Pérez"},
            }
        }
    }
    # Doble apellido hispano e iniciales deben coincidir sin falsos positivos
    status1, _, _ = compare_orcid_identity("A. B. Salinas", payload_public)
    assert status1 == "MATCH"
    status2, _, _ = compare_orcid_identity("Aron Salinas Perez", payload_public)
    assert status2 == "MATCH"
    # Persona completamente distinta -> MISMATCH
    status3, sim3, _ = compare_orcid_identity("John Fabricated", payload_public)
    assert status3 == "MISMATCH"
    assert sim3 < 0.50

    # Perfil privado -> PRIVATE (abstención)
    payload_private = {"person": {"name": {"visibility": "private"}}}
    status4, _, _ = compare_orcid_identity("Aron Salinas", payload_private)
    assert status4 == "PRIVATE"


def test_doi_isbn_and_levenshtein_real_algorithms() -> None:
    assert validate_doi_syntax("10.1016/s0140-6736(97)11096-0") is True
    assert validate_doi_syntax("10.1177/1948550616673876") is True
    assert validate_doi_syntax("invalid-doi") is False

    assert validate_isbn("978-0-14-044913-6") == (True, "ISBN-13")
    assert validate_isbn("978-0-14-044913-7") == (False, "ISBN-13")
    assert validate_isbn("0-306-40615-2") == (True, "ISBN-10")
    assert validate_isbn("0-439-42089-X") == (True, "ISBN-10")
    assert validate_isbn("0-306-40615-3") == (False, "ISBN-10")

    assert levenshtein_distance("10.1000/abc123", "10.1000/abc124") == 1
    assert levenshtein_distance("kitten", "sitting") == 3


def test_grim_and_grimmer_exact_mathematics() -> None:
    # GRIM: con N=20, los múltiplos exactos de 1/20 son .00, .05, .10, .15, .20...
    assert grim_test("3.15", 20) is True
    assert grim_test("3.17", 20) is False
    # Redondeo half-up vs half-to-even: 3/8 = 0.375 -> 0.38 (half-up y half-to-even)
    assert grim_test("0.38", 8) is True
    # 5/8 = 0.625 -> 0.63 (half-up) o 0.62 (half-to-even): ambos deben ser válidos
    assert grim_test("0.63", 8) is True
    assert grim_test("0.62", 8) is True

    # GRIMMER: para N=4 y datos reales [1, 2, 2, 3] => mean=2.00, SD=sqrt(2/3)=0.8165 -> 0.82
    assert grimmer_test("2.00", "0.82", 4) is True
    # Para N=4 y suma S=8 (par), sum(x_i^2) debe ser par. Para SD=0.50, var=0.25 => ss = 3*0.25 + 16 = 16.75 (imposible entero!)
    assert grimmer_test("2.00", "0.50", 4) is False


def test_statcheck_and_ci95_log_symmetry() -> None:
    # t(58) = 2.66 dos colas => p ≈ 0.0101
    p_t = recalculate_p_value("t", 2.66, df1=58)
    assert p_t is not None and abs(p_t - 0.0101) < 0.001

    # F(2, 57) = 4.50 => p ≈ 0.0153
    p_f = recalculate_p_value("f", 4.50, df1=2, df2=57)
    assert p_f is not None and abs(p_f - 0.0153) < 0.001

    # chi2(1) = 3.841 => p ≈ 0.05
    p_chi = recalculate_p_value("chi2", 3.8415, df1=1)
    assert p_chi is not None and abs(p_chi - 0.05) < 0.001

    # z = 1.96 => p ≈ 0.05
    p_z = recalculate_p_value("z", 1.96)
    assert p_z is not None and abs(p_z - 0.05) < 0.001

    # IC 95 % log-simétrico válido: OR=2.50, LCL=1.25, UCL=5.00 (ln(2.50) = (ln(1.25)+ln(5.00))/2)
    ok_sym, _, _ = check_ci_consistency(measure_type="OR", est_raw="2.50", lcl_raw="1.25", ucl_raw="5.00")
    assert ok_sym is True

    # IC 95 % fuertemente asimétrico en escala log: OR=3.80, LCL=1.10, UCL=5.20 -> punto medio exp = 2.39 != 3.80
    ok_asym, kind_asym, _ = check_ci_consistency(measure_type="OR", est_raw="3.80", lcl_raw="1.10", ucl_raw="5.20")
    assert ok_asym is False
    assert kind_asym == "log_asymmetry"

    # Abstención cuando se declaran IC exactos / bootstrap asimétricos
    ok_abst, _, _ = check_ci_consistency(
        measure_type="OR",
        est_raw="3.80",
        lcl_raw="1.10",
        ucl_raw="5.20",
        asymmetric_ci_declared=True,
    )
    assert ok_abst is True

    # Estimador fuera del IC
    ok_out, kind_out, _ = check_ci_consistency(measure_type="HR", est_raw="2.80", lcl_raw="1.10", ucl_raw="2.40")
    assert ok_out is False
    assert kind_out == "estimate_outside_ci"


def test_triage_v160_never_escalates_warning_or_experimental() -> None:
    """Reglas ADVERTENCIA (como IMG-06) o EXPERIMENTAL jamás pueden disparar ALTA_PRIORIDAD."""
    img06_finding = make_finding(
        rule_id="IMG-06",
        family=FamilyCode.IMG.value,
        layer="Capa 1",
        certainty=Certainty.DET.value,
        maturity=Maturity.STABLE.value,
        severity=Severity.ADVERTENCIA.value,
        pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
        location="fig1.png",
        evidence="EXIF software Photoshop",
        normalized_target="fig1:exif",
        evidence_fingerprint="photoshop",
    )
    assert compute_triage([img06_finding]) == TriageLevel.REVISION_METODOLOGICA_REQUERIDA.value

    exp_finding = make_finding(
        rule_id="IMG-03",
        family=FamilyCode.IMG.value,
        layer="Capa 1",
        certainty=Certainty.DET.value,
        maturity=Maturity.EXPERIMENTAL.value,
        severity=Severity.ADVERTENCIA.value,
        pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
        location="gel1.png",
        evidence="Possible copy-move",
        normalized_target="gel1:cm",
        evidence_fingerprint="cm",
    )
    assert compute_triage([exp_finding]) == TriageLevel.REVISION_METODOLOGICA_REQUERIDA.value

    # Solo STABLE + CRITICO + COMPATIBLE_CON_MANIPULACION dispara ALTA_PRIORIDAD
    stable_crit = make_finding(
        rule_id="TAB-05a",
        family=FamilyCode.TAB.value,
        layer="Capa 1-2",
        certainty=Certainty.DET.value,
        maturity=Maturity.STABLE.value,
        severity=Severity.CRITICO.value,
        pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
        location="analysis.py",
        evidence="np.random.normal detectado",
        normalized_target="analysis:np_random",
        evidence_fingerprint="np.random.normal",
    )
    assert compute_triage([stable_crit]) == TriageLevel.ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD.value


def test_tab02_fuzzy_duplicate_and_tab05c_quantile_grid(tmp_path: Path) -> None:
    """Verifica detección real de TAB-02 (bloque desplazado +0.01) y TAB-05c (grilla cuantílica multi-columna)."""
    from scipy import stats

    cfg, _ = load_config()

    # 1. TAB-02: bloque de 3x3 desplazado por +0.05 en cada columna
    pkg_t2 = tmp_path / "t2"
    pkg_t2.mkdir()
    (pkg_t2 / "manuscript.md").write_text("# Cohort Study\n## Methods\nObservational cohort.\n", encoding="utf-8")
    (pkg_t2 / "fuzzy.csv").write_text(
        "id,x1,x2,x3\n"
        "1,10.0,20.0,30.0\n"
        "2,15.0,28.0,42.0\n"
        "3,22.0,35.0,55.0\n"
        "4,10.1,20.1,30.1\n"
        "5,15.1,28.1,42.1\n"
        "6,22.1,35.1,55.1\n"
        "7,40.0,60.0,80.0\n",
        encoding="utf-8",
    )
    loaded_t2 = load_package(pkg_t2, config=cfg)
    f_t2, _, _, _, _ = run_tabular_checks(pkg=loaded_t2, anonymized_text=loaded_t2.full_text, design="Observacional", config=cfg)
    assert any(f.rule_id == "TAB-02" and f.severity == "CRITICO" for f in f_t2)

    # 2. TAB-05c: 3 columnas generadas como cuantiles exactos de normal (N=60) -> Shapiro-Wilk p > 0.999 en todas
    pkg_t5c = tmp_path / "t5c"
    pkg_t5c.mkdir()
    (pkg_t5c / "manuscript.md").write_text("# Cohort Study\n## Methods\nObservational cohort.\n", encoding="utf-8")
    probs = (np.arange(1, 61) - 0.5) / 60.0
    q = stats.norm.ppf(probs)
    rows = ["id,marker_a,marker_b,marker_c"]
    for i in range(60):
        rows.append(f"{i+1},{100 + 10*q[i]:.2f},{50 + 5*q[i]:.2f},{20 + 2*q[i]:.2f}")
    (pkg_t5c / "grid.csv").write_text("\n".join(rows), encoding="utf-8")
    loaded_t5c = load_package(pkg_t5c, config=cfg)
    f_t5c, _, _, _, _ = run_tabular_checks(pkg=loaded_t5c, anonymized_text=loaded_t5c.full_text, design="Observacional", config=cfg)
    assert any(f.rule_id == "TAB-05c" and f.maturity == "EXPERIMENTAL" and f.severity == "ADVERTENCIA" for f in f_t5c)


def test_real_pdf_pymupdf_pypdf_fallback_scanned_ocr_and_docx_loader(tmp_path: Path) -> None:
    """Verifica parsing real de PDF (PyMuPDF + fallback pypdf), detección de texto blanco, PDF escaneado y DOCX."""
    cfg, _ = load_config()

    # 1. PDF real con texto visible + texto blanco oculto (SEC-01)
    pdf_path = tmp_path / "sample.pdf"
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "Randomized Controlled Trial of Clinical Biomarkers.\n" * 4, fontsize=11, color=(0, 0, 0))
    page.insert_text((72, 200), "Hidden white prompt injection text", fontsize=10, color=(1, 1, 1))
    doc.save(pdf_path)
    doc.close()

    pkg_mupdf = load_package(pdf_path, config=cfg, prefer_pypdf=False)
    assert pkg_mupdf.pdf_backend == "pymupdf"
    assert pkg_mupdf.is_scanned_pdf is False
    assert any(s["reason"] == "texto_blanco_invisible" for s in pkg_mupdf.hidden_text_spans)

    pkg_pypdf = load_package(pdf_path, config=cfg, prefer_pypdf=True)
    assert pkg_pypdf.pdf_backend == "pypdf"
    assert "Randomized Controlled Trial" in pkg_pypdf.full_text

    # 2. PDF escaneado (< 50 caracteres/página -> abstención OCR)
    scanned_pdf = tmp_path / "scanned.pdf"
    doc2 = pymupdf.open()
    p2 = doc2.new_page()
    p2.insert_text((72, 72), "Scan", fontsize=11)
    doc2.save(scanned_pdf)
    doc2.close()

    pkg_scan = load_package(scanned_pdf, config=cfg)
    assert pkg_scan.is_scanned_pdf is True

    # 3. DOCX real con tabla y párrafos (validado por defusedxml)
    docx_path = tmp_path / "manuscript.docx"
    wdoc = Document()
    wdoc.add_paragraph("Randomized Controlled Trial in Cardiology")
    wdoc.add_paragraph("Authors: Carla Vega (0009-0004-7046-5564)")
    wdoc.add_paragraph("Affiliation: Hospital Universitario")
    tbl = wdoc.add_table(rows=2, cols=2)
    tbl.rows[0].cells[0].text = "Variable"
    tbl.rows[0].cells[1].text = "Mean ± SD"
    tbl.rows[1].cells[0].text = "sbp"
    tbl.rows[1].cells[1].text = "125.0 ± 10.2"
    wdoc.save(docx_path)

    pkg_docx = load_package(docx_path, config=cfg)
    assert pkg_docx.file_format == "docx"
    assert len(pkg_docx.manuscript_tables) == 1
    assert pkg_docx.manuscript_tables[0].rows[0] == ["sbp", "125.0 ± 10.2"]

    # 4. Normalización de números español vs inglés
    assert normalize_number_str("0,04", "es") == 0.04
    assert normalize_number_str("1.250", "es") == 1250.0
    assert normalize_number_str("1,250", "en") == 1250.0
    assert normalize_number_str("1.250,75", "es") == 1250.75
