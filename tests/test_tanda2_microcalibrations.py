"""Pruebas de regresión para la micro-calibración final (Tanda 2, pre-congelamiento v1.0.0)."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from health_audit.checks.references import parse_references
from health_audit.cli import run_audit
from health_audit.ingest.loader import split_sections
from health_audit.ingest.security import HttpResponseData


def test_tanda2_cal1_self_doi_first_and_circuit_breaker_honesty(tmp_path: Path) -> None:
    """Punto 1: self_doi se consulta antes que la bibliografía; bajo 429/circuit breaker, REF-02a va a rules_not_verified (nunca a passed)."""
    ms = tmp_path / "self_doi_priority.md"
    ms.write_text(
        "# Retracted Cancer Paper Test\n"
        "DOI: https://doi.org/10.1371/journal.pone.0279120\n"
        "Authors: Lin Chen\nAffiliation: Cancer Institute\n\n"
        "## Methods\nIn vitro HeLa cell culture assay.\n\n"
        "## Declarations\nFunding: Grant. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n"
        "1. Smith A (2020). First ref. J Oncol. https://doi.org/10.1000/bib1\n"
        "2. Jones B (2021). Second ref. J Oncol. https://doi.org/10.1000/bib2\n",
        encoding="utf-8",
    )

    # Caso A: verificar orden — self_doi se consulta ANTES que bib1/bib2, y detecta retractación aunque bib1/bib2 devuelvan 429
    call_order: list[str] = []
    lock = threading.Lock()

    def _transport_self_first(url: str, headers: dict[str, str], timeout: int) -> HttpResponseData:
        with lock:
            call_order.append(url)
        if "0279120" in url and "crossref.org" in url:
            body = json.dumps(
                {
                    "message": {
                        "DOI": "10.1371/journal.pone.0279120",
                        "title": ["Retracted Cancer Paper Test"],
                        "updated-by": [
                            {
                                "DOI": "10.1371/journal.pone.0304502",
                                "type": "retraction",
                                "label": "Retraction",
                                "source": "publisher",
                                "updated": {"date-parts": [[2024, 5, 23]]},
                            }
                        ],
                    }
                }
            ).encode()
            return HttpResponseData(status_code=200, headers={}, body=body, final_url=url)
        return HttpResponseData(status_code=429, headers={}, body=b"{}", final_url=url)

    m_ok, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_first",
        online=True,
        http_transport=_transport_self_first,
        dns_resolver=lambda h: ["93.184.216.34"],
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert any("0279120" in u for u in call_order[:2]), f"self_doi no fue consultado primero: {call_order[:4]}"
    assert any(f["rule_id"] == "REF-02a" and "0279120" in f["evidence"] for f in m_ok.findings)

    # Caso B: Crossref 429 desde el inicio -> REF-02a debe ir a rules_not_verified, NUNCA a rules_passed (invariante disjunta)
    def _transport_all_429(url: str, headers: dict[str, str], timeout: int) -> HttpResponseData:
        return HttpResponseData(status_code=429, headers={}, body=b"{}", final_url=url)

    m_429, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_429",
        online=True,
        http_transport=_transport_all_429,
        dns_resolver=lambda h: ["93.184.216.34"],
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert "REF-02a" not in m_429.rules_passed
    nv_ids = {x["rule_id"] for x in m_429.rules_not_verified}
    assert "REF-02a" in nv_ids
    # Verificar invariante estricta de conjuntos disjuntos (hallazgos no informativos vs passed/not_verified/not_applicable)
    f_non_info = {f["rule_id"] for f in m_429.findings if f["severity"] != "INFORMATIVO"}
    p_ids = set(m_429.rules_passed)
    na_ids = set(m_429.rules_not_applicable)
    assert (f_non_info & p_ids) == set()
    assert (p_ids & nv_ids) == set()
    assert (na_ids & p_ids) == set()


def test_tanda2_cal2_unnumbered_elife_frontiers_table_refs_and_softhyphen_doi(tmp_path: Path) -> None:
    """Punto 2: bibliografías autor-año eLife/Frontiers sin desfase, tabla 'References' ignorada y DOI con soft-hyphen unido."""
    # A. eLife autor-año sin numerar + HTML <i> en Crossref
    elife_refs_txt = (
        "References\n"
        "Research article\n"
        "eLife 2024;12:RP90192\n"
        "Adams PD, Afonine PV, Bunkóczi G. 2010. PHENIX: a comprehensive python-\xadbased\n"
        "system for macromolecular structure solution. Acta Crystallographica 66:213–221.\n"
        "DOI: https://doi.org/10.1107/\u200b\nS0907444909052925, PMID: 20124702\n"
        "Chen VB, Arendall WB, Headd JJ, Richardson DC. 2010. MolProbity: all-\xadatom\n"
        "structure validation for macromolecular crystallography. Acta Crystallographica 66:12–21.\n"
        "DOI: https://doi.org/10.1107/S0907444909042073, PMID: 20057044\n"
    )
    elife_refs = parse_references(elife_refs_txt, self_dois=["10.7554/elife.90192"])
    assert len(elife_refs) == 2
    assert elife_refs[0].first_author_surname == "adams"
    assert elife_refs[0].doi == "10.1107/S0907444909052925"
    assert "PHENIX" in elife_refs[0].title
    assert elife_refs[1].first_author_surname == "chen"
    assert elife_refs[1].doi == "10.1107/S0907444909042073"
    assert "MolProbity" in elife_refs[1].title

    # B. Frontiers con columna de tabla 'References' en página intermedia + header 'Hu et al.' + Lesné 2006
    frontiers_doc = (
        "# Nanomedicine for Alzheimer Disease\n\n"
        "## Introduction\nSummary table below.\n"
        "References\nPolymer NPs\nPLGA\nAβ\nNone\n5xFAD\n\n"
        "## Discussion\nAs shown by Lesné et al. (2006), oligomers impair memory.\n\n"
        "References\n"
        "Abbas, H., Sayed, N. S. E., Youssef, N. A., et al. (2022). Novel luteolin-loaded\n"
        "nanoparticles for brain-targeted therapy. Biol. Trace Elem. Res. doi:10.1007/s12011-021-03073-7\n"
        "Frontiers in Cell and Developmental Biology\n"
        "frontiersin.org\n"
        "14\n"
        "Hu et al.\n"
        "10.3389/fcell.2023.1228679\n"
        "Lesné, S., Koh, M. T., Kotilinek, L., et al. (2006). A specific amyloid-beta protein\n"
        "assembly in the brain impairs memory. Nature 440(7082), 352–357. doi:10.1038/nature04533\n"
    )
    secs = split_sections(frontiers_doc)
    f_refs = parse_references(secs["references"], self_dois=["10.3389/fcell.2023.1228679"])
    assert len(f_refs) == 2
    assert f_refs[0].doi == "10.1007/s12011-021-03073-7"
    assert f_refs[1].doi == "10.1038/nature04533"
    assert f_refs[1].first_author_surname == "lesne"
    assert f_refs[1].year == 2006

    # C. DOI partido con soft-hyphen (\xad\n) a mitad de palabra (PLOS Medicine clean_01)
    plos_soft = (
        "References\n"
        "5.\n"
        "Boyne DJ, Cheung WY. Shortened adjuvant chemotherapy. JAMA Netw Open. 2021;4:e213587. "
        "https://doi.org/10.1001/jamanetworko\xad\npen.2021.3587 PMID: 33783516\n"
    )
    p_refs = parse_references(plos_soft)
    assert len(p_refs) == 1
    assert p_refs[0].doi == "10.1001/jamanetworkopen.2021.3587"


def test_tanda2_cal3_ing03_methods_only_and_consent_ethics_variants(tmp_path: Path) -> None:
    """Punto 3: ING-03 acota gatillos animales/tejido a Methods y acepta 'ethical approval' y 'consented'."""
    # A. Estudio puramente in vitro que menciona 'mice'/'murine' solo en Introduction/Discussion -> ING-03 NA
    invitro = tmp_path / "invitro_only.md"
    invitro.write_text(
        "# Structural Biochemistry of Enzyme X\n"
        "Authors: Maria Diaz\nAffiliation: Institute of Structural Biology\n\n"
        "## Introduction\nPrevious murine models in mice suggested altered folding.\n\n"
        "## Methods\nRecombinant protein was expressed in vitro in HEK293 cell line and analyzed by cryo-EM and western blot.\n\n"
        "## Discussion\nUnlike earlier rat studies, our in vitro kinetics clarify the catalytic site.\n\n"
        "## Declarations\nFunding: Grant. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n1. Doe A (2022). Enzyme folding. J Mol Biol. doi: 10.1000/enz1.\n",
        encoding="utf-8",
    )
    m_iv, _ = run_audit(input_path=invitro, out_dir=tmp_path / "out_iv", fixed_timestamp="2026-01-01T00:00:00Z")
    assert [f for f in m_iv.findings if f["rule_id"] == "ING-03"] == []
    assert "ING-03" in m_iv.rules_not_applicable

    # B. Estudio clínico con 'ethical approval' y 'participants consented' -> ING-03 passed
    clinical = tmp_path / "clinical_variants.md"
    clinical.write_text(
        "# Cohort Study of Breast Cancer Therapy\n"
        "Authors: Luis Gomez\nAffiliation: Oncology Center\n\n"
        "## Methods\nThis retrospective cohort study received ethical approval (Ref 2024-88) and all participants consented to participate.\n\n"
        "## Results\nHazard ratio 0.72 (95% CI 0.58-0.90, p = 0.004).\n\n"
        "## Declarations\nFunding: Public grant. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n1. Doe B (2022). Cancer survival. Lancet. doi: 10.1000/canc1.\n",
        encoding="utf-8",
    )
    m_cl, _ = run_audit(input_path=clinical, out_dir=tmp_path / "out_cl", fixed_timestamp="2026-01-01T00:00:00Z")
    assert [f for f in m_cl.findings if f["rule_id"] == "ING-03"] == []
    assert "ING-03" in m_cl.rules_passed


def test_tanda2_cal4_concurrent_ref_lookup_is_byte_for_byte_deterministic(tmp_path: Path) -> None:
    """Punto 4: pool concurrente (max_workers=4) con latencias invertidas produce salidas idénticas byte a byte (META-02)."""
    ms = tmp_path / "concurrent_refs.md"
    ms.write_text(
        "# Multi-Reference Determinism Check\n"
        "Authors: Ana Perez\nAffiliation: Medical School\n\n"
        "## Methods\nIn vitro cell line assay using western blot.\n\n"
        "## Declarations\nFunding: Grant. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n"
        "1. Alpha A (2021). Missing paper alpha. J Test. https://doi.org/10.1000/miss1\n"
        "2. Beta B (2021). Valid paper beta. J Test. https://doi.org/10.1000/ok2\n"
        "3. Gamma C (2021). Mismatched paper gamma. J Test. https://doi.org/10.1000/mis3\n"
        "4. Delta D (2021). Missing paper delta. J Test. https://doi.org/10.1000/miss4\n"
        "5. Epsilon E (2021). Valid paper epsilon. J Test. https://doi.org/10.1000/ok5\n",
        encoding="utf-8",
    )

    def _make_transport(invert_delays: bool):
        def _transport(url: str, headers: dict[str, str], timeout: int) -> HttpResponseData:
            # Simular llegadas fuera de orden distintas entre corrida A y corrida B
            if "miss1" in url:
                time.sleep(0.06 if invert_delays else 0.005)
                body = b'{"responseCode":100}' if "doi.org/api/handles/" in url else b"{}"
                return HttpResponseData(status_code=404, headers={}, body=body, final_url=url)
            if "miss4" in url:
                time.sleep(0.005 if invert_delays else 0.06)
                body = b'{"responseCode":100}' if "doi.org/api/handles/" in url else b"{}"
                return HttpResponseData(status_code=404, headers={}, body=body, final_url=url)
            if "ok2" in url:
                body = json.dumps(
                    {"message": {"DOI": "10.1000/ok2", "title": ["Valid paper beta"], "author": [{"family": "Beta"}], "issued": {"date-parts": [[2021]]}}}
                ).encode()
                return HttpResponseData(status_code=200, headers={}, body=body, final_url=url)
            if "mis3" in url:
                time.sleep(0.03 if invert_delays else 0.01)
                body = json.dumps(
                    {"message": {"DOI": "10.1000/mis3", "title": ["Completely Unrelated <i>Wheat</i> Paper"], "author": [{"family": "Other"}], "issued": {"date-parts": [[2015]]}}}
                ).encode()
                return HttpResponseData(status_code=200, headers={}, body=body, final_url=url)
            if "ok5" in url:
                body = json.dumps(
                    {"message": {"DOI": "10.1000/ok5", "title": ["Valid paper epsilon"], "author": [{"family": "Epsilon"}], "issued": {"date-parts": [[2021]]}}}
                ).encode()
                return HttpResponseData(status_code=200, headers={}, body=body, final_url=url)
            return HttpResponseData(status_code=404, headers={}, body=b"{}", final_url=url)

        return _transport

    m_a, dir_a = run_audit(
        input_path=ms,
        out_dir=tmp_path / "run_a",
        online=True,
        http_transport=_make_transport(True),
        dns_resolver=lambda h: ["93.184.216.34"],
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    m_b, dir_b = run_audit(
        input_path=ms,
        out_dir=tmp_path / "run_b",
        online=True,
        http_transport=_make_transport(False),
        dns_resolver=lambda h: ["93.184.216.34"],
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert m_a.run_id == m_b.run_id
    assert (dir_a / "audit_manifest.json").read_bytes() == (dir_b / "audit_manifest.json").read_bytes()
    ref_locations = [f["location"] for f in m_a.findings if f["rule_id"] in ("REF-01a", "REF-01b")]
    assert ref_locations == [
        "Referencia #1 (DOI: 10.1000/miss1)",
        "Referencia #4 (DOI: 10.1000/miss4)",
        "Referencia #3 (DOI: 10.1000/mis3)",
    ]
