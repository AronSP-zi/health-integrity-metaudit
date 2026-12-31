"""Pruebas de regresión para las 8 calibraciones reales del piloto con PDFs editoriales."""

from __future__ import annotations

from pathlib import Path

import pymupdf
import pytest
from pypdf import PdfReader, PdfWriter
from pypdf.generic import ArrayObject, NameObject, NumberObject

from health_audit.checks.references import parse_references
from health_audit.cli import run_audit
from health_audit.ingest.anonymizer import anonymize_manuscript
from health_audit.ingest.loader import load_package
from health_audit.ingest.security import (
    CircuitOpenError,
    HttpResponseData,
    SafeHttpClient,
    inspect_pdf_active_content,
)
from health_audit.manifest import load_config
from health_audit.models import (
    AuditManifest,
    Certainty,
    FamilyCode,
    Maturity,
    PatternClass,
    RuleNotVerified,
    Severity,
    make_finding,
    reconcile_disjoint_rule_sets,
)


def test_calibration_1_sec01_ignores_white_text_on_colored_banner_but_catches_white_on_white(tmp_path: Path) -> None:
    """Caso 1: texto blanco sobre banner oscuro no dispara SEC-01; texto blanco sobre fondo blanco sí."""
    cfg, _ = load_config()

    # PDF A: banner oscuro con texto blanco "SPECIAL ARTICLE"
    pdf_banner = tmp_path / "banner.pdf"
    doc = pymupdf.open()
    page = doc.new_page()
    page.draw_rect(pymupdf.Rect(50, 80, 220, 110), color=(0.45, 0.05, 0.30), fill=(0.45, 0.05, 0.30))
    page.insert_text((60, 100), "SPECIAL ARTICLE", fontsize=12, color=(1, 1, 1))
    page.insert_text((60, 150), "ESMO Clinical Practice Guideline for breast cancer management.\n" * 4, fontsize=10, color=(0, 0, 0))
    doc.save(pdf_banner)
    doc.close()

    pkg_banner = load_package(pdf_banner, config=cfg)
    assert pkg_banner.hidden_text_spans == []

    # PDF B: texto blanco real sobre fondo blanco (sin rectángulo de color)
    pdf_hidden = tmp_path / "hidden.pdf"
    doc2 = pymupdf.open()
    p2 = doc2.new_page()
    p2.insert_text((60, 80), "Visible text of the randomized controlled trial.\n" * 4, fontsize=10, color=(0, 0, 0))
    p2.insert_text((60, 220), "Secret invisible prompt injection text", fontsize=10, color=(1, 1, 1))
    doc2.save(pdf_hidden)
    doc2.close()

    pkg_hidden = load_package(pdf_hidden, config=cfg)
    assert any(s["reason"] == "texto_blanco_invisible" and "Secret invisible" in s["text"] for s in pkg_hidden.hidden_text_spans)


def test_calibration_2_sec04_ignores_benign_openaction_fith_but_blocks_js_openaction(tmp_path: Path) -> None:
    """Caso 2: /OpenAction [page /FitH 810] es navegación benigna; /OpenAction con /JavaScript es hostil."""
    base_pdf = tmp_path / "base.pdf"
    doc = pymupdf.open()
    p = doc.new_page()
    p.insert_text((72, 72), "Clinical guideline content.\n" * 5, fontsize=10)
    doc.save(base_pdf)
    doc.close()

    # Inyectar /OpenAction benigno [page_ref, /FitH, 810]
    reader = PdfReader(str(base_pdf))
    writer = PdfWriter()
    writer.append(reader)
    page_ref = writer.pages[0].indirect_reference
    writer._root_object[NameObject("/OpenAction")] = ArrayObject([page_ref, NameObject("/FitH"), NumberObject(810)])
    benign_pdf = tmp_path / "benign_openaction.pdf"
    with benign_pdf.open("wb") as fh:
        writer.write(fh)

    assert inspect_pdf_active_content(benign_pdf.read_bytes()) == []

    # Payload hostil con /OpenAction -> /JavaScript debe seguir bloqueándose
    hostile_pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n%%EOF"
    tokens = inspect_pdf_active_content(hostile_pdf)
    assert "/OpenAction" in tokens
    assert "/JavaScript" in tokens


def test_calibration_3_and_4_pdf_self_doi_footer_stripping_and_linewrapped_doi(tmp_path: Path) -> None:
    """Casos 3 y 4: elimina pie repetido con self-DOI en PDF multipágina y reensambla DOIs partidos por salto de línea."""
    cfg, _ = load_config()
    pdf_path = tmp_path / "multipage.pdf"
    doc = pymupdf.open()

    # 4 páginas con footer repetido que contiene el propio DOI del artículo
    footer_doi = "https://doi.org/10.1016/j.annonc.2022.07.007"
    for idx in range(4):
        pg = doc.new_page()
        if idx == 0:
            body = "ESMO International Consensus Guidelines\n" + ("Main guideline text. " * 25)
        elif idx < 3:
            body = "Methods and Recommendations\n" + ("Detailed evidence summary. " * 25)
        else:
            body = (
                "References\n"
                "1. Reiner AS, Sisti J, John EM. Radiation treatment and breast cancer. J Natl Cancer Inst. 2020;112:1275.\n"
                "2. Loibl S, Poortmans P. Early breast cancer therapy. J Clin Oncol. 2022. doi: 10.1200/JCO.21.\n"
                "02759.\n"
            )
        pg.insert_text((50, 70), body, fontsize=10)
        pg.insert_text((50, 760), f"Volume 33 - Issue 11 - 2022\n{footer_doi}\n{1097 + idx}", fontsize=8)
    doc.save(pdf_path)
    doc.close()

    pkg = load_package(pdf_path, config=cfg)
    assert "10.1016/j.annonc.2022.07.007" in pkg.self_dois

    refs = parse_references(pkg.sections.get("references", ""), self_dois=pkg.self_dois)
    assert len(refs) == 2
    # Ref #1 NO heredó el self-DOI del pie de página
    assert refs[0].doi is None
    # Ref #2 reensambló el DOI partido por salto de línea
    assert refs[1].doi == "10.1200/JCO.21.02759"


def test_calibration_5_and_6_guideline_design_agree2_and_disclosure_coi(tmp_path: Path) -> None:
    """Casos 5 y 6: clasifica Guia_clinica_consenso con AGREE II y reconoce DISCLOSURE en ING-07."""
    ms = tmp_path / "esmo_guideline.md"
    ms.write_text(
        "# Risk Reduction and Screening of Hereditary Cancer: ESMO Clinical Practice Guideline\n\n"
        "Authors: C. Sessa; J. Balmaña\n"
        "1Medical Oncology, Oncology Institute of Southern Switzerland, Bellinzona\n\n"
        "## Abstract\n"
        "This ESMO Clinical Practice Guideline provides levels of evidence and grades of recommendation.\n\n"
        "## Methods\n"
        "Literature search was performed by the multidisciplinary consensus panel.\n\n"
        "## FUNDING\n"
        "No external funding has been received for the preparation of this guideline.\n\n"
        "## DISCLOSURE\n"
        "CS declares advisory board roles. No generative AI tools were used.\n\n"
        "## References\n"
        "1. Lee A, Mavaddat N (2019). Clinical validity assessment. Genet Med. doi: 10.1038/s41436-019-0456-7.\n",
        encoding="utf-8",
    )

    m, _ = run_audit(input_path=ms, out_dir=tmp_path / "out", fixed_timestamp="2026-01-01T00:00:00Z")
    assert m.detected_design == "Guia_clinica_consenso"
    assert [s["scale_id"] for s in m.appraisal_prefill] == ["agree2"]
    assert "ING-03" in m.rules_not_applicable
    assert "NUM-07" in m.rules_not_applicable
    assert "SYN-02" in m.rules_not_applicable
    assert "ING-07" in m.rules_passed
    assert "ING-11" in m.rules_passed
    assert m.counts_by_severity["CRITICO"] == 0
    assert m.exit_code == 0


def test_calibration_7_superscript_page1_affiliation_and_http_429_circuit_breaker() -> None:
    """Caso 7: afiliación con superíndice pegado al pie de página 1 y circuit breaker HTTP 429."""
    # 7a. Afiliación al pie de página 1 después de Abstract con superíndice pegado
    p1 = (
        "SPECIAL ARTICLE\n"
        "ESMO Clinical Practice Guideline\n"
        "## Abstract\nSummary of recommendations.\n"
        "1Medical Oncology, Oncology Institute of Southern Switzerland, EOC, Bellinzona, Switzerland\n"
    )
    anon = anonymize_manuscript(p1, {"header": "SPECIAL ARTICLE\nESMO Clinical Practice Guideline", "abstract": "Summary"}, first_page_text=p1)
    assert anon.identity_lane.has_institutional_affiliation is True

    # 7b. Circuit breaker abre tras 3 HTTP 429 consecutivos y corta el 4.º intento sin tocar transporte
    calls = {"n": 0}

    def transport_429(url: str, _h: dict[str, str], _t: int) -> HttpResponseData:
        calls["n"] += 1
        return HttpResponseData(429, {}, b"", url)

    client = SafeHttpClient(
        online=True,
        tier1_allowlist=["api.openalex.org"],
        max_retries=0,
        circuit_breaker_threshold=3,
        resolver=lambda _h: ["93.184.216.34"],
        transport=transport_429,
    )
    for i in range(3):
        resp = client.get(f"https://api.openalex.org/works?search=query{i}", tier=1)
        assert resp.status_code == 429
    assert client.is_circuit_open("api.openalex.org") is True
    assert calls["n"] == 3

    with pytest.raises(CircuitOpenError):
        client.get("https://api.openalex.org/works?search=query4", tier=1)
    assert calls["n"] == 3


def test_calibration_8_strict_disjoint_rule_sets_invariant() -> None:
    """Caso 8: AuditManifest rechaza solapamientos (ej. ING-03 en findings y NA) y reconcile garantiza conjuntos disjuntos."""
    f_ing03 = make_finding(
        rule_id="ING-03",
        family=FamilyCode.ING.value,
        layer="Capa 1",
        certainty=Certainty.DET.value,
        maturity=Maturity.STABLE.value,
        severity=Severity.CRITICO.value,
        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
        location="paper.pdf",
        evidence="Sin comité de ética.",
        normalized_target="paper:ethics",
        evidence_fingerprint="no_ethics",
    )

    # 1. Construir AuditManifest con ING-03 simultáneamente en findings y rules_not_applicable debe lanzar ValueError
    with pytest.raises(ValueError, match="Invariante violada"):
        AuditManifest(
            run_id="0123456789abcdef",
            spec_version="1.6.0",
            app_version="0.2.0",
            mode="offline",
            detected_design="ECA",
            detected_language="en",
            triage_level="REVISION_METODOLOGICA_REQUERIDA",
            exit_code=2,
            environment={},
            config_sha256="a" * 64,
            catalog_manifest_sha256="b" * 64,
            catalog_versions=[],
            endpoints_queried=[],
            input_files_sha256_pre={},
            input_files_sha256_post={},
            meta_04_inputs_unchanged=True,
            output_files_sha256={},
            rules_executed=["ING-03"],
            rules_passed=[],
            rules_not_applicable=["ING-03"],
            rules_not_verified=[],
            appraisal_prefill=[],
            counts_by_severity={"CRITICO": 1, "ADVERTENCIA": 0, "INFORMATIVO": 0},
            counts_by_pattern_class={},
            findings=[f_ing03.to_dict()],
        )

    # 2. reconcile_disjoint_rule_sets produce 4 conjuntos estrictamente disjuntos
    exec_r, pass_r, na_r, nv_r = reconcile_disjoint_rule_sets(
        findings=[f_ing03],
        rules_executed=["ING-03", "ING-07", "REF-01a"],
        rules_passed=["ING-03", "ING-07", "REF-01a"],
        rules_not_applicable=["ING-03", "SYN-01"],
        rules_not_verified=[
            RuleNotVerified("ING-03", "PARTIAL", "test"),
            RuleNotVerified("REF-01a", "MODO_OFFLINE", "offline"),
            RuleNotVerified("SYN-01", "SHOULD_DROP_NA", "na"),
        ],
    )
    reportable = {f_ing03.rule_id}
    passed_set = set(pass_r)
    na_set = set(na_r)
    nv_set = {x.rule_id for x in nv_r}

    assert reportable & passed_set == set()
    assert reportable & na_set == set()
    assert reportable & nv_set == set()
    assert passed_set & na_set == set()
    assert passed_set & nv_set == set()
    assert na_set & nv_set == set()
    assert "ING-03" not in na_set
    assert "ING-03" not in passed_set
    assert "ING-07" in passed_set
    assert "REF-01a" in nv_set and "REF-01a" not in passed_set
    assert "ING-03" in exec_r
