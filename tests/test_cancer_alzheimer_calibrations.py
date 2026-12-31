"""Pruebas de regresión para los 5 ajustes del piloto cáncer/Alzheimer (v1.0.0)."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from health_audit.checks.images import (
    build_masked_subpanel_canvas,
    detect_copy_move_intra_image,
    detect_subpanel_duplicates_sift,
    segment_photo_subpanels,
)
from health_audit.checks.references import clean_doi, parse_references
from health_audit.cli import run_audit
from health_audit.ingest.security import HttpResponseData, detect_evasion_signals


def test_cancer_alz_cal_1_nature_initials_compound_surnames_and_ref01b(tmp_path: Path) -> None:
    """Ajuste 1: iniciales con punto estilo Nature, apellidos compuestos y versiones '2.0' no disparan falsos REF-01b."""
    refs_txt = (
        "References\n"
        "19. de Vries, L. E., Huitinga, I., Kessels, H. W., Swaab, D. F. & Verhaagen, J. "
        "The concept of resilience to Alzheimer's Disease: current definitions and cellular and molecular mechanisms. "
        "Mol. Neurodegener. 19, 33. https://doi.org/10.1186/s13024-024-00719-7 (2024).\n"
        "52. Percie du Sert, N. et al. The ARRIVE guidelines 2.0: Updated guidelines for reporting animal research. "
        "PLoS Biol 18, e3000410. https://doi.org/10.1371/journal.pbio.3000410 (2020).\n"
        "69. Yu, G. enrichplot: Visualization of Functional Enrichment Result, "
        "<https://doi.org/10.18129/B9.bioc.enrichplot; \u200bh\u200bt\u200bt\u200bp\u200bs\u200b://bioconductor.org> (2018).\n"
    )
    refs = parse_references(refs_txt)
    assert len(refs) == 3
    assert "The concept of resilience" in refs[0].title
    assert "The ARRIVE guidelines 2.0" in refs[1].title
    assert "enrichplot" in refs[2].title

    ms = tmp_path / "nature_refs.md"
    ms.write_text(
        "# Experimental Alzheimer Murine Study\n"
        "Authors: Ana Lopez\nAffiliation: Hunter College\n\n"
        "## Methods\nAll animal procedures were approved by the Institutional Animal Care and Use Committee (IACUC) using transgenic mice.\n\n"
        "## Declarations\nFunding: NIH. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n"
        "1. de Vries, L. E., Huitinga, I. & Verhaagen, J. The concept of resilience to Alzheimer's Disease: current definitions. Mol. Neurodegener. https://doi.org/10.1186/s13024-024-00719-7 (2024).\n"
        "2. Percie du Sert, N. et al. The ARRIVE guidelines 2.0: Updated guidelines for reporting animal research. PLoS Biol. https://doi.org/10.1371/journal.pbio.3000410 (2020).\n",
        encoding="utf-8",
    )

    def _mock_transport(url: str, headers: dict[str, str], timeout: int) -> HttpResponseData:
        if "s13024-024-00719-7" in url:
            body = json.dumps(
                {
                    "message": {
                        "DOI": "10.1186/s13024-024-00719-7",
                        "title": ["The concept of resilience to Alzheimer's Disease: current definitions"],
                        "author": [{"family": "de Vries"}],
                        "issued": {"date-parts": [[2024]]},
                    }
                }
            ).encode()
            return HttpResponseData(status_code=200, headers={}, body=body, final_url=url)
        if "pbio.3000410" in url:
            body = json.dumps(
                {
                    "message": {
                        "DOI": "10.1371/journal.pbio.3000410",
                        "title": ["The ARRIVE guidelines 2.0: Updated guidelines for reporting animal research"],
                        "author": [{"family": "Percie du Sert"}],
                        "issued": {"date-parts": [[2020]]},
                    }
                }
            ).encode()
            return HttpResponseData(status_code=200, headers={}, body=body, final_url=url)
        return HttpResponseData(status_code=404, headers={}, body=b"{}", final_url=url)

    m, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_nat",
        online=True,
        http_transport=_mock_transport,
        dns_resolver=lambda h: ["93.184.216.34"],
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    ref01b = [f for f in m.findings if f["rule_id"] == "REF-01b"]
    assert ref01b == []


def test_cancer_alz_cal_2_sec01_ignores_nature_typographic_glyph_string() -> None:
    """Ajuste 2: SEC-01 ignora el string tipográfico blanco '1234567890();,:' pero sigue atrapando texto oculto alfabético."""
    findings = detect_evasion_signals(
        full_text="Normal paper text.",
        hidden_text_spans=[
            {"page": 1, "reason": "texto_blanco_invisible", "text": "1234567890();,:"},
            {"page": 2, "reason": "texto_blanco_invisible", "text": "hidden keyword stuffing text"},
        ],
        pdf_active_tokens=[],
        vba_macros=[],
        source_name="nature_paper.pdf",
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-01"
    assert "hidden keyword stuffing" in findings[0].evidence


def test_cancer_alz_cal_3_ing03_recognizes_iacuc_and_exempts_animal_invitro_consent(tmp_path: Path) -> None:
    """Ajuste 3: ING-03 acepta IACUC / Animal Ethics Committee y exime consentimiento humano en estudios murinos/in vitro incluso si citan ensayos clínicos."""
    ms = tmp_path / "murine_iacuc.md"
    ms.write_text(
        "# SHP2 in Murine Colorectal Tumor Model\n"
        "Authors: Wei Zhang\nAffiliation: Hebei Medical University\n\n"
        "## Introduction\nRecent clinical trials in human subjects showed limited efficacy.\n\n"
        "## Methods\n"
        "In vitro cell lines and murine xenograft models were used. "
        "All animal procedures were approved by the Institutional Animal Care and Use Committee (IACUC) and conducted following ARRIVE guidelines.\n\n"
        "## Declarations\nFunding: National grant. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n"
        "1. Doe J (2023). Phase I placebo-controlled clinical trial in patients. J Biol. doi: 10.1000/animal.\n",
        encoding="utf-8",
    )
    m, _ = run_audit(input_path=ms, out_dir=tmp_path / "out_iacuc", fixed_timestamp="2026-01-01T00:00:00Z")
    ing03 = [f for f in m.findings if f["rule_id"] == "ING-03"]
    assert ing03 == []
    assert "ING-03" in m.rules_passed


def test_cancer_alz_cal_4_doi_2digit_linewrap_backmatter_and_monotonic_ref_numbers() -> None:
    """Ajuste 4: re-úne DOIs con 2 dígitos o \\u200b\\n tras salto, limpia '.Correspondence' y descarta números de página sueltos (678., 549.)."""
    assert clean_doi("10.1038/s41380-025-03036-7.Correspondence") == "10.1038/s41380-025-03036-7"

    raw_refs = (
        "References\n"
        "4.\n"
        "Author A. Cancer metastasis. Semin Cancer Biol 2012; 22:234–249. https://doi.org/10.1016/j.semcancer.2012.\n"
        "03.006 PMID: 22484561\n"
        "5.\n"
        "Author B. DNA pooling. BMC Med Genomics. 2008;1:44. https://doi.org/10.1186/1755-8794-1-\n"
        "44.\n"
        "6.\n"
        "Heneka M. NLRP3 in APP/PS1 mice. Nature 493, 674–\n"
        "678. https://doi.org/10.1038/nature11729 (2013).\n"
        "7.\n"
        "Heneka MT. Neuroinflammation. Lancet Neurol 14, 388–405. "
        "\u200bh\u200bt\u200bt\u200bp\u200bs\u200b://doi.org/10.1016/S1474-4422(\u200b\n1\u200b5\u200b)\u200b70016-5 (2015).\n"
        "8.\n"
        "Berkowitz LE. Morris Water Task. Sci Rep 8, 16153. https://doi.org/10.1038/s4159\u200b\n8-018-34368-w (2018).\n"
        "9.\n"
        "Hartig SM. ImageJ. Curr Protoc. \u200bh\u200bt\u200bt\u200bp\u200bs\u200b://doi.org/10.1002/0471142727.mb1415s102\u200b\n"
        "\t10.\t Christensen A. Staining. Methods Mol Biol. https://doi.org/10.1007/978-1-0716-0544-8_14 (2020).\n"
        "Supplementary information available at https://doi.org/10.1038/s41380-025-03036-7.\n"
        "Correspondence and requests for materials should be addressed to Dr. X.\n"
        "Publisher's note Springer Nature remains neutral.\n"
    )
    refs = parse_references(raw_refs, self_dois=["10.1038/s41380-025-03036-7"])
    assert [r.index for r in refs] == [4, 5, 6, 7, 8, 9, 10]
    assert refs[0].doi == "10.1016/j.semcancer.2012.03.006"
    assert refs[1].doi == "10.1186/1755-8794-1-44"
    assert refs[2].doi == "10.1038/nature11729"
    assert refs[3].doi == "10.1016/S1474-4422(15)70016-5"
    assert refs[4].doi == "10.1038/s41598-018-34368-w"
    assert refs[5].doi == "10.1002/0471142727.mb1415s102"
    assert refs[6].doi == "10.1007/978-1-0716-0544-8_14"


def test_cancer_alz_cal_5_deterministic_subpanel_segmentation_rescues_composite_copy_move() -> None:
    """Ajuste 5: segmentación determinística por componentes conectados + SIFT/RANSAC rescata copia entre sub-paneles con fondo blanco > 55 %."""
    # Lienzo compuesto 900x700 con >65% fondo blanco + 2 sub-paneles de microscopía con parche duplicado entre ellos
    canvas = np.full((700, 900), 255, dtype=np.uint8)
    yy, xx = np.mgrid[0:200, 0:220].astype(np.float64)
    panel_a = np.clip(
        110.0 + 45.0 * np.sin(xx * 0.21 + 0.3) * np.cos(yy * 0.19) + 30.0 * np.sin((xx - yy) * 0.14),
        10,
        220,
    ).astype(np.uint8)
    panel_b = np.clip(
        115.0 + 40.0 * np.cos(xx * 0.17 + 1.1) * np.sin(yy * 0.23) + 28.0 * np.cos((xx + yy) * 0.11),
        10,
        220,
    ).astype(np.uint8)
    # Inyectar región duplicada (solapamiento parcial de 130x130) del panel A en el panel B
    panel_b[30:160, 40:170] = panel_a[30:160, 40:170]

    canvas[60:260, 60:280] = panel_a
    canvas[60:260, 360:580] = panel_b
    # Añadir gráfico de barras plano abajo (debe ser excluido de sub-paneles fotográficos)
    canvas[420:620, 100:780] = 255
    canvas[615:620, 100:780] = 0
    canvas[420:620, 100:105] = 0

    boxes1 = segment_photo_subpanels(canvas)
    boxes2 = segment_photo_subpanels(canvas)
    assert boxes1 == boxes2  # 100 % determinístico
    assert len(boxes1) == 2

    has_sp1, inl1, pair1 = detect_subpanel_duplicates_sift(canvas, boxes1, min_inliers=12)
    has_sp2, inl2, pair2 = detect_subpanel_duplicates_sift(canvas, boxes2, min_inliers=12)
    assert (has_sp1, inl1, pair1) == (has_sp2, inl2, pair2)  # 100 % determinístico
    assert has_sp1 is True
    assert inl1 >= 12
    assert pair1 == (1, 2)

    masked = build_masked_subpanel_canvas(canvas, boxes1)
    has_cm, cm_cnt, _ = detect_copy_move_intra_image(masked, min_matches=10, min_spatial_dist_px=24.0)
    assert has_cm is True
    assert cm_cnt >= 10
