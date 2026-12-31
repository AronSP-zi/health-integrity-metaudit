"""Pruebas de regresión para los 7 ajustes de calibración del piloto OA real (v1.0.0)."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from health_audit.checks.governance import classify_study_design
from health_audit.checks.images import detect_western_blot_splice, is_photographic_or_gel_raster
from health_audit.checks.references import extract_crossref_retraction_info, parse_references
from health_audit.checks.statistics import extract_ci_triplets
from health_audit.cli import run_audit
from health_audit.ingest.loader import split_sections
from health_audit.ingest.security import HttpResponseData


def test_oa_calibration_1_plos_standalone_ref_numbers_and_et_al_title() -> None:
    """Ajuste 1: parse_references soporta números en línea propia (PLOS ONE) y extrae el título tras 'et al.'."""
    plos_refs = (
        "References\n"
        "1.\n"
        "Pan P, Du X, Zhou Q, et al. Characteristics of lymphocyte subsets in COVID-19.\n"
        "Virol J. 2022; 19(1):57. https://doi.org/10.1186/s12985-022-01786-2 PMID: 35346253\n"
        "156.\n"
        "Mehra MR, Desai SS, Ruschitzka F, Patel AN. RETRACTED: Hydroxychloroquine or chloroquine with or without a macrolide for treatment of COVID-19: a multinational registry analysis.\n"
        "Lancet. 2020. https://doi.org/10.1016/S0140-6736(20)31180-6\n"
        "157.\n"
        "Gautret P, Lagier JC, Parola P, et\xa0al.\n"
        "Hydroxychloroquine and azithromycin as a treatment of COVID-19: results of an open-label non-randomized clinical trial.\n"
        "Int J Antimicrob Agents. 2020; 56(1):105949. https://doi.org/10.1016/j.ijantimicag.2020.105949\n"
    )
    refs = parse_references(plos_refs)
    assert len(refs) == 3
    assert [r.index for r in refs] == [1, 156, 157]
    assert refs[1].doi == "10.1016/S0140-6736(20)31180-6"
    assert refs[2].doi == "10.1016/j.ijantimicag.2020.105949"
    assert "Hydroxychloroquine and azithromycin" in refs[2].title
    assert "org/10" not in refs[0].title


def test_oa_calibration_2_split_sections_ignores_table_references_column() -> None:
    """Ajuste 2: split_sections elige la bibliografía real al final y no una columna de tabla titulada 'References'."""
    text = (
        "REVIEW\n"
        "Coinfection of COVID-19 and malaria\n"
        "Abstract\n"
        "Narrative overview of clinical interactions.\n"
        "Table 1 Summary of cohorts\n"
        "Study\n"
        "References\n"
        "[33]\n"
        "[34]\n"
        "Pathophysiology\n"
        "Detailed clinical discussion citing prior trials [77].\n"
        "More discussion paragraphs covering host immunity and cytokine storm.\n"
        "More discussion paragraphs covering epidemiology and therapeutic management.\n"
        "Conclusions\n"
        "Further clinical studies are needed.\n"
        "References\n"
        "\t 77.\t Gautret P, Lagier JC, Parola P, et\xa0al. Hydroxychloroquine and azithromycin as a treatment of COVID-19: results of an open-label non-randomized clinical trial. Int J Antimicrob Agent. 2020;56:105949.\n"
    )
    secs = split_sections(text)
    assert "Gautret P" in secs["references"]
    assert "Pathophysiology" not in secs["references"]
    refs = parse_references(secs["references"])
    assert len(refs) == 1
    assert refs[0].index == 77
    assert "Hydroxychloroquine and azithromycin" in refs[0].title


def test_oa_calibration_3_clinical_95ci_extraction_and_num05_errors(tmp_path: Path) -> None:
    """Ajuste 3: NUM-05 extrae IC 95 % clínicos con coma/corchetes/guion largo y detecta límites invertidos y estimador fuera de IC."""
    sample_text = (
        "Risk was elevated (OR: 1.79, 95% CI 1.31–2.45; p<0.001) and hazard ratio(HR):1.335, 95% CI 1.223–1.457. "
        "Change in FIB-4 was -0.26 (95% CI -0.22, -0.30) and placebo was (-0.03 [95% CI -0.09, -0.05])."
    )
    triplets = extract_ci_triplets(sample_text)
    assert len(triplets) == 4
    measures = [t[0] for t in triplets]
    assert measures == ["OR", "HR", "EST", "EST"]

    ms = tmp_path / "clinical_ci_errors.md"
    ms.write_text(
        "# Randomized Controlled Trial of Metabolic Biomarkers\n\n"
        "Authors: Ana Torres\nAffiliation: Universidad de Chile\n\n"
        "## Methods\n"
        "Randomized double-blind controlled trial registered at NCT01234567 with IRB approval #2025-10.\n"
        "Continuous outcomes are reported as median (distribution free 95% CI).\n\n"
        "## Results\n"
        f"{sample_text}\n\n"
        "## Declarations\nFunding: Public grant. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n1. Doe J (2023). Trial outcomes. J Med. doi: 10.1000/test1.\n",
        encoding="utf-8",
    )
    m, _ = run_audit(input_path=ms, out_dir=tmp_path / "out", fixed_timestamp="2026-01-01T00:00:00Z")
    num05 = [f for f in m.findings if f["rule_id"] == "NUM-05"]
    assert len(num05) == 2
    ev_blob = " | ".join(f["evidence"] for f in num05)
    assert "límite inferior (-0.22) mayor que límite superior (-0.30)" in ev_blob
    assert "-0.03 está fuera de su propio IC 95 % [-0.09, -0.05]" in ev_blob


def test_oa_calibration_4_chart_raster_rejected_and_ultrasound_divider_ignored() -> None:
    """Ajuste 4: gráficos de barras/líneas quedan excluidos de IMG-02/03/07 y divisores negros/blancos no disparan IMG-07."""
    # Gráfico de barras sintético (fondo blanco ~75 %, bloques planos)
    chart = np.full((300, 450), 255, dtype=np.uint8)
    chart[240:243, 40:420] = 0
    chart[30:243, 40:43] = 0
    chart[100:240, 80:140] = 80
    chart[130:240, 180:240] = 140
    chart[70:240, 280:340] = 190
    assert is_photographic_or_gel_raster(chart) is False

    # Imagen de ultrasonido de 2 paneles con divisor vertical negro en el centro (no es empalme de Western blot)
    yy, xx = np.mgrid[0:200, 0:400].astype(np.float64)
    us = 90.0 + 35.0 * np.sin(xx * 0.13) * np.cos(yy * 0.17) + 18.0 * np.cos((xx + yy) * 0.09)
    us_u8 = np.clip(us, 15, 220).astype(np.uint8)
    us_u8[:, 198:203] = 2  # divisor vertical negro entre Panel A y Panel B
    assert is_photographic_or_gel_raster(us_u8) is True
    has_sp, _, _ = detect_western_blot_splice(us_u8)
    assert has_sp is False


def test_oa_calibration_5_narrative_review_not_misclassified_as_rs() -> None:
    """Ajuste 5: una revisión narrativa/institucional que menciona meta-análisis previos sin PRISMA/PROSPERO es Revision_narrativa."""
    text = (
        "REVIEW\n"
        "Severe COVID-19 infection: An institutional review and literature overview\n"
        "Abstract\n"
        "This overview summarizes clinical profiles and prior meta-analysis findings on viral coinfection.\n"
        "Discussion\n"
        "A previous systematic review reported similar mortality rates.\n"
        "References\n"
        "1. Smith A. Review. 2023.\n"
    )
    secs = split_sections(text)
    design, _ = classify_study_design(text, secs)
    assert design == "Revision_narrativa"


def test_oa_calibration_6_crossref_online_retraction_self_and_cited(tmp_path: Path) -> None:
    """Ajuste 6: en --online, Crossref updated-by/update-to/is-retracted-by detecta retractación del manuscrito propio y de citas fuera del snapshot."""
    # Prueba directa del extractor de esquema Crossref
    cr_msg = {
        "DOI": "10.1371/journal.pone.0277706",
        "title": ["Retracted Liver Study"],
        "updated-by": [
            {
                "DOI": "10.1371/journal.pone.0339230",
                "type": "retraction",
                "label": "Retraction",
                "source": "publisher",
                "updated": {"date-parts": [[2025, 12, 19]]},
            }
        ],
    }
    info = extract_crossref_retraction_info(cr_msg)
    assert info is not None
    assert info["retraction_date"] == "2025-12-19"
    assert "10.1371/journal.pone.0339230" in info["reason"]

    # Prueba integrada --online con transporte determinístico mockeando Crossref
    ms = tmp_path / "self_and_cited_retracted.md"
    ms.write_text(
        "# Liver Steatosis Clinical Study\n"
        "DOI: 10.1371/journal.pone.0277706\n"
        "Authors: Carlos Ruiz\nAffiliation: Hospital Clínico\n\n"
        "## Abstract\nThis narrative review discusses metabolic outcomes.\n\n"
        "## Discussion\nAs demonstrated in a prior clinical study [1], therapy improved survival.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n"
        "1. Brown K (2021). External Clinical Trial Not In Snapshot. J Clin. doi: 10.9999/external.retracted.2021.\n",
        encoding="utf-8",
    )

    def _mock_transport(url: str, headers: dict[str, str], timeout: int) -> HttpResponseData:
        if "10.1371/journal.pone.0277706" in url:
            body = json.dumps({"message": cr_msg}).encode("utf-8")
            return HttpResponseData(status_code=200, headers={}, body=body, final_url=url)
        if "10.9999/external.retracted.2021" in url:
            body = json.dumps(
                {
                    "message": {
                        "DOI": "10.9999/external.retracted.2021",
                        "title": ["External Retracted Trial Not In Snapshot"],
                        "author": [{"family": "Brown"}],
                        "issued": {"date-parts": [[2021]]},
                        "relation": {"is-retracted-by": [{"id": "10.9999/retraction.notice"}]},
                    }
                }
            ).encode("utf-8")
            return HttpResponseData(status_code=200, headers={}, body=body, final_url=url)
        return HttpResponseData(status_code=404, headers={}, body=b"{}", final_url=url)

    m, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_online",
        online=True,
        http_transport=_mock_transport,
        dns_resolver=lambda host: ["93.184.216.34"],
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    ref02a = [f for f in m.findings if f["rule_id"] == "REF-02a"]
    assert len(ref02a) == 2
    loc_and_ev = " || ".join(f"{f['location']} {f['evidence']}" for f in ref02a)
    assert "10.1371/journal.pone.0277706" in loc_and_ev
    assert "10.9999/external.retracted.2021" in loc_and_ev


def test_oa_calibration_7_red04_excludes_publisher_and_bibliographic_acronyms(tmp_path: Path) -> None:
    """Ajuste 7: RED-04 no marca siglas editoriales/bibliográficas (PLOS, ONE, BMC, DOI, PMID, ISSN)."""
    ms = tmp_path / "editorial_acronyms.md"
    ms.write_text(
        "# Narrative Review of Clinical Reporting\n"
        "Authors: Laura Vega\nAffiliation: Universidad de Concepción\n\n"
        "## Abstract\n"
        "Articles published in PLOS ONE and BMC journals include DOI, PMID, and ISSN metadata.\n"
        "PLOS ONE PLOS ONE PLOS ONE BMC BMC BMC DOI DOI DOI PMID PMID PMID ISSN ISSN ISSN.\n\n"
        "## Methods\nLiterature search in PubMed and Scopus between 2020 and 2025.\n\n"
        "## Discussion\nLimitations and contradictory evidence are discussed.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n1. Doe J (2024). Reporting standards. PLOS ONE. doi: 10.1371/journal.pone.0000001.\n",
        encoding="utf-8",
    )
    m, _ = run_audit(input_path=ms, out_dir=tmp_path / "out_red04", fixed_timestamp="2026-01-01T00:00:00Z")
    red04 = [f for f in m.findings if f["rule_id"] == "RED-04"]
    assert red04 == []
