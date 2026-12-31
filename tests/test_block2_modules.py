"""Pruebas completas del Bloque 2: oa_scraper, claims (BM25), images (OpenCV seed=0), biomed, reproducibility y writing."""

from __future__ import annotations

import io
import json
import math
from pathlib import Path

import numpy as np
import pymupdf
from PIL import Image

from health_audit.checks.claims import bm25_rank_passages
from health_audit.checks.images import (
    compute_dhash,
    compute_phash,
    detect_copy_move_intra_image,
    detect_transformed_duplicate_orb,
    detect_western_blot_splice,
    hamming_distance,
)
from health_audit.checks.reproducibility import run_script_in_sandbox, validate_boolean_query
from health_audit.cli import run_audit
from health_audit.ingest.oa_scraper import (
    EthicalOAScraper,
    FetchedSource,
    extract_text_from_html,
    extract_text_from_jats_xml,
    reconstruct_openalex_abstract,
)
from health_audit.ingest.security import EphemeralWorkspace, HttpResponseData, SafeHttpClient
from health_audit.models import TriageLevel


def _make_textured_microscopy_image(width: int = 320, height: int = 240, phase: float = 0.0) -> np.ndarray:
    """Genera una imagen raster fotográfica/microscopía rica en textura 100 % determinística (sin random)."""
    yy, xx = np.mgrid[0:height, 0:width].astype(np.float64)
    # Superposición determinística de ondas + manchas celulares Gaussianas para generar cientos de keypoints ORB reales
    bg = 90.0 + 30.0 * np.sin(xx * 0.07 + phase) * np.cos(yy * 0.06 - phase)
    bg += 22.0 * np.sin((xx * 0.19 + yy * 0.13) + phase)
    bg += 15.0 * np.cos((xx * 0.31 - yy * 0.27) * 1.1)
    # Añadir 18 "células/bandas" asimétricas determinísticas
    for k in range(1, 19):
        cx = ((k * 73 + int(phase * 10)) % (width - 40)) + 20
        cy = ((k * 53 + int(phase * 7)) % (height - 40)) + 20
        rx = 5.0 + (k % 5) * 2.2
        ry = 4.0 + ((k * 3) % 4) * 2.5
        amp = 85.0 if k % 2 == 0 else -55.0
        bg += amp * np.exp(-(((xx - cx) / rx) ** 2 + ((yy - cy) / ry) ** 2))
    return np.clip(bg, 0, 255).astype(np.uint8)


def _public_dns(_host: str) -> list[str]:
    return ["93.184.216.34"]


# ---------------------------------------------------------------------------
# 1. EthicalOAScraper (Europe PMC JATS XML, Unpaywall HTML/PDF, robots.txt, paywall)
# ---------------------------------------------------------------------------

def test_oa_scraper_europe_pmc_jats_xml_robots_txt_and_paywall_fallback(tmp_path: Path) -> None:
    jats_xml = (
        b"<article><front><article-meta><title-group>"
        b"<article-title>Randomized Trial of Drug X in Heart Failure</article-title>"
        b"</title-group><abstract><p>No significant difference in mortality was observed (12% vs 13%).</p></abstract>"
        b"</article-meta></front><body><sec><p>In this clinical trial of 240 patients, Drug X showed 12% mortality compared to 13% in placebo, with no significant difference.</p></sec></body></article>"
    )

    def mock_transport(url: str, _h: dict[str, str], _t: int) -> HttpResponseData:
        # Caso A: Europe PMC JATS XML OA
        if "europepmc" in url and "10.1000/oa.jats" in url:
            body = json.dumps({
                "resultList": {
                    "result": [{"pmcid": "PMC999999", "isOpenAccess": "Y", "title": "Drug X Trial", "abstractText": "Abstract"}]
                }
            }).encode()
            return HttpResponseData(200, {"content-type": "application/json"}, body, url)
        if url.endswith("/PMC999999/fullTextXML"):
            return HttpResponseData(200, {"content-type": "application/xml"}, jats_xml, url)

        # Caso B: Unpaywall OA HTML bloqueado por robots.txt
        if "unpaywall.org/v2/10.1000/robots.blocked" in url:
            body = json.dumps({
                "is_oa": True,
                "title": "Blocked Journal",
                "best_oa_location": {"url_for_landing_page": "https://blocked-repo.org/private/article.html"},
            }).encode()
            return HttpResponseData(200, {"content-type": "application/json"}, body, url)
        if url == "https://blocked-repo.org/robots.txt":
            return HttpResponseData(200, {"content-type": "text/plain"}, b"User-agent: *\nDisallow: /private/\n", url)

        # Caso C: Fuente bajo paywall con abstract en OpenAlex (jamás elude paywall)
        if "api.openalex.org/works/https://doi.org/10.1000/paywalled" in url:
            body = json.dumps({
                "title": "Paywalled Paper",
                "abstract_inverted_index": {"Open": [0], "abstract": [1], "only": [2]},
                "best_oa_location": {"is_oa": False},
            }).encode()
            return HttpResponseData(200, {"content-type": "application/json"}, body, url)

        return HttpResponseData(404, {"content-type": "application/json"}, b"{}", url)

    client = SafeHttpClient(
        online=True,
        tier1_allowlist=["www.ebi.ac.uk", "api.unpaywall.org", "api.openalex.org"],
        resolver=_public_dns,
        transport=mock_transport,
    )

    with EphemeralWorkspace() as tmp_dir:
        scraper = EthicalOAScraper(http_client=client, tmp_dir=tmp_dir, max_source_mb=20)

        src_jats = scraper.fetch_by_doi("10.1000/oa.jats")
        assert src_jats.is_fulltext is True
        assert src_jats.source_type == "jats_xml"
        assert src_jats.access_status == "OK_FULLTEXT"
        assert "240 patients" in src_jats.text

        src_robots = scraper.fetch_by_doi("10.1000/robots.blocked")
        assert src_robots.is_fulltext is False
        assert src_robots.access_status == "ROBOTS_TXT_DISALLOWED"

        src_paywall = scraper.fetch_by_doi("10.1000/paywalled")
        assert src_paywall.is_fulltext is False
        assert src_paywall.access_status == "FUENTE_BAJO_PAYWALL_SOLO_ABSTRACT"
        assert src_paywall.abstract == "Open abstract only"

    assert reconstruct_openalex_abstract({"hello": [0], "world": [1]}) == "hello world"
    assert "Clean paragraph" in extract_text_from_html(b"<html><script>evil()</script><body><p>Clean paragraph</p></body></html>")
    t_j, a_j, f_j = extract_text_from_jats_xml(jats_xml)
    assert "Drug X" in t_j and "12%" in a_j and "240 patients" in f_j


# ---------------------------------------------------------------------------
# 2. Claims (CLM-01..06a/b + BM25 + side-by-side HTML)
# ---------------------------------------------------------------------------

def test_claims_clm01_clm02ab_bm25_clm05_clm06a_and_side_by_side_html(tmp_path: Path) -> None:
    # Prueba directa de Okapi BM25 determinístico
    passages = [
        "Introduction describing general epidemiology of cardiovascular conditions.",
        "In this randomized trial, Drug X showed no significant difference in mortality (12% vs 13%, p = 0.72).",
        "Discussion on pharmacokinetic half-life and renal excretion pathways.",
    ]
    ranked = bm25_rank_passages("Drug X significantly reduced mortality by 85%", passages, top_k=2)
    assert ranked[0][0] == 1  # Recupera el pasaje exacto de mortalidad

    ms = tmp_path / "claims_faulty.md"
    ms.write_text(
        "# Randomized Clinical Trial Demonstrating In Vivo Validation of Compound Z\n\n"
        "Authors: Elena Soto\nAffiliation: Universidad Austral\n\n"
        "## Abstract\n"
        "This randomized clinical trial confirmed clinical efficacy in patients for Compound Z.\n\n"
        "## Introduction\n"
        "The prevalence of hypertension reaches 45% in elderly adults across urban centers. "
        "As previously reported by Smith et al. (2022) [1], \"Compound Z cured ninety percent of all terminal tumors within one week\" "
        "and significantly reduced mortality by 85% in a clinical trial [1]. "
        "Another claim was cited in Jones (2019).\n\n"
        "## Methods\n"
        "We performed exclusively molecular docking and computational simulation in silico using synthetic datasets.\n\n"
        "## Conclusions\n"
        "Our results provide in vivo validation of Compound Z.\n\n"
        "## Declarations\n"
        "Funding: None. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n"
        "1. Smith A (2022). In vitro cytotoxicity of Compound Z in murine cell lines. J Exp Biol. doi: 10.1000/smith.2022.\n"
        "2. Wikipedia contributors (2023). Hypertension. https://en.wikipedia.org/wiki/Hypertension.\n",
        encoding="utf-8",
    )

    prefetched = {
        "10.1000/smith.2022": FetchedSource(
            doi="10.1000/smith.2022",
            source_url="https://www.ebi.ac.uk/europepmc/webservices/rest/PMC12345/fullTextXML",
            source_type="jats_xml",
            is_fulltext=True,
            title="In vitro cytotoxicity of Compound Z in murine cell lines",
            abstract="Compound Z showed no significant difference in cell viability (12% vs 13%).",
            text=(
                "In vitro cytotoxicity of Compound Z in murine cell lines.\n"
                "We cultured murine cell lines and tested Compound Z in vitro.\n"
                "Compound Z showed no significant difference in survival or mortality (12% vs 13%, p = 0.72)."
            ),
            access_status="OK_FULLTEXT",
        )
    }

    m, run_dir = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_clm",
        online=False,
        enable_heuristics=True,
        prefetched_oa_sources=prefetched,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )

    rules = {f["rule_id"] for f in m.findings}
    assert "CLM-01" in rules
    assert "CLM-02a" in rules  # cita literal inventada + cifra 85% falsa + modelo in vitro citado como clínico
    assert "CLM-02b" in rules  # inversión de polaridad detectada vía BM25
    assert "CLM-05" in rules   # cited in + Wikipedia
    assert "CLM-06a" in rules  # métodos in silico vs título/conclusiones in vivo/clinical trial
    assert m.triage_level == TriageLevel.ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD.value

    html = (run_dir / "reporte_autor.html").read_text(encoding="utf-8")
    assert "class='side-by-side'" in html


# ---------------------------------------------------------------------------
# 3. Image Forensics (IMG-01..07 con OpenCV seed=0 y EXIF/XMP)
# ---------------------------------------------------------------------------

def test_image_forensics_img01_img02_img03_img04_img06_img07(tmp_path: Path) -> None:
    base_gray = _make_textured_microscopy_image(320, 240, phase=0.2)

    # IMG-01: dHash / pHash exacto
    assert hamming_distance(compute_dhash(base_gray), compute_dhash(base_gray.copy())) == 0
    assert hamming_distance(compute_phash(base_gray), compute_phash(base_gray.copy())) == 0

    # IMG-02: copia volteada horizontalmente + cambio de brillo/contraste -> ORB + RANSAC (seed=0)
    flipped_bright = np.clip(np.fliplr(base_gray).astype(np.float64) * 1.12 + 8.0, 0, 255).astype(np.uint8)
    ok_dup, inliers, mode = detect_transformed_duplicate_orb(base_gray, flipped_bright, min_inliers=20)
    assert ok_dup is True
    assert inliers >= 20
    assert "espejo" in mode

    # Determinismo estricto en dos llamadas consecutivas de IMG-02
    ok_dup2, inliers2, mode2 = detect_transformed_duplicate_orb(base_gray, flipped_bright, min_inliers=20)
    assert (ok_dup, inliers, mode) == (ok_dup2, inliers2, mode2)

    # IMG-03: clonado intra-imagen (copy-move) pegando parche 90x90 de textura rica dentro del mismo gel
    cm_img = _make_textured_microscopy_image(360, 260, phase=1.1)
    patch = cm_img[30:130, 30:130].copy()
    cm_img[120:220, 210:310] = patch
    has_cm, cm_cnt, _ = detect_copy_move_intra_image(cm_img, min_matches=10, min_spatial_dist_px=24.0)
    assert has_cm is True
    assert cm_cnt >= 10

    # IMG-07: empalme vertical abrupto en Western blot sintético
    yy, xx = np.mgrid[0:180, 0:240].astype(np.float64)
    gel = 180.0 + 4.0 * np.sin(xx * 0.25) * np.cos(yy * 0.2)
    # Inserta corte abrupto (salto de intensidad de fondo de +45 en x = 120)
    gel[:, 120:] -= 45.0
    gel_u8 = np.clip(gel, 0, 255).astype(np.uint8)
    has_sp, sp_x, sp_z = detect_western_blot_splice(gel_u8, zscore_threshold=6.0, min_height_fraction=0.60)
    assert has_sp is True
    assert abs(sp_x - 119) <= 2
    assert sp_z > 6.0

    # Integración completa en paquete de laboratorio (IMG-01, IMG-02, IMG-04, IMG-06 EXIF Photoshop)
    pkg_dir = tmp_path / "lab_images_pkg"
    pkg_dir.mkdir()
    (pkg_dir / "manuscript.md").write_text(
        "# In Vitro Western Blot Study of Cell Signaling\n\n"
        "Authors: Pedro Rojas\nAffiliation: Instituto Biomédico\n\n"
        "## Methods\nIn vitro Western blot and microscopy experiments were conducted.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n1. Doe J (2021). Blot methods. J Biol. doi: 10.1000/blot.\n",
        encoding="utf-8",
    )

    # Guardar control_fig1.png y treated_fig2.png (duplicado exacto -> IMG-01 manipulación) con EXIF Photoshop (IMG-06 informativo)
    im_ctrl = Image.fromarray(base_gray).convert("RGB")
    exif = im_ctrl.getexif()
    exif[305] = "Adobe Photoshop 2026"
    im_ctrl.save(pkg_dir / "control_fig1.jpg", format="JPEG", exif=exif, dpi=(72, 72))
    im_ctrl.save(pkg_dir / "treated_fig2.jpg", format="JPEG", dpi=(72, 72))
    Image.fromarray(flipped_bright).convert("RGB").save(pkg_dir / "mutant_fig3.png", format="PNG", dpi=(300, 300))

    m, _ = run_audit(input_path=pkg_dir, out_dir=tmp_path / "out_img", fixed_timestamp="2026-01-01T00:00:00Z")
    by_rule = {f["rule_id"]: f for f in m.findings}
    assert "IMG-01" in by_rule
    assert "IMG-02" in by_rule
    assert "IMG-04" in by_rule  # ancho 320 < 600 y 72 DPI < 150
    assert "IMG-06" in by_rule and by_rule["IMG-06"]["severity"] == "INFORMATIVO"
    assert m.triage_level == TriageLevel.ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD.value


# ---------------------------------------------------------------------------
# 4. Biomed (BIO-01 ICLAC y BIO-02 cebadores/secuencias)
# ---------------------------------------------------------------------------

def test_biomed_iclac_and_primer_validation(tmp_path: Path) -> None:
    ms = tmp_path / "lab_biomed.md"
    ms.write_text(
        "# In Vitro Cancer Cell Line Assay\n\n"
        "Authors: Camila Fuentes\nAffiliation: Laboratorio de Oncología Molecular\n\n"
        "## Methods\n"
        "Human breast cancer MDA-MB-435 cells and KB cells were cultured in vitro for RT-PCR and Western blot. "
        "Primers used: forward primer: 5'-ACGTXYZACGTACGTACGTA-3'; "
        "forward: 5'-GCTAGCTAGCTAGCTAGCTA-3'; reverse: 5'-GCTAGCTAGCTAGCTAGCTA-3'; "
        "oligo: 5'-AAAAAAAACGATCGATCG-3'.\n\n"
        "## Declarations\nFunding: Grant. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n1. Capes-Davis A (2010). Check your cultures. Int J Cancer. doi: 10.1002/ijc.25242.\n",
        encoding="utf-8",
    )

    m, _ = run_audit(input_path=ms, out_dir=tmp_path / "out_bio", fixed_timestamp="2026-01-01T00:00:00Z")
    assert m.detected_design == "Laboratorio"
    bio01 = [f for f in m.findings if f["rule_id"] == "BIO-01"]
    bio02 = [f for f in m.findings if f["rule_id"] == "BIO-02"]
    assert len(bio01) >= 2  # MDA-MB-435 + KB
    assert all(f["severity"] == "CRITICO" for f in bio01)
    assert len(bio02) >= 3  # caracteres no IUPAC + forward==reverse + homopolímero AAAAAAAA


# ---------------------------------------------------------------------------
# 5. Reproducibility (REP-01..05, Boolean parser y Sandbox opt-in sin red)
# ---------------------------------------------------------------------------

def test_reproducibility_boolean_parser_fair_scripts_and_optin_sandbox(tmp_path: Path) -> None:
    # 5a. Validador booleano PRISMA-S
    assert validate_boolean_query('("hypertension" OR "blood pressure") AND ("telemedicine")') == []
    errs = validate_boolean_query('("hypertension" AND OR "stroke") AND (')
    assert len(errs) >= 2

    # 5b. Sandbox opt-in bloquea red y ejecuta scripts limpios
    clean_script = tmp_path / "clean_run.py"
    clean_script.write_text("x = sum(range(10))\nassert x == 45\n", encoding="utf-8")
    ok_c, msg_c = run_script_in_sandbox(clean_script, data_files=[], timeout_seconds=10, max_ram_mb=512)
    assert ok_c is True and "exit=0" in msg_c

    net_script = tmp_path / "try_net.py"
    net_script.write_text("import socket\nsocket.create_connection(('example.com', 80), timeout=2)\n", encoding="utf-8")
    ok_n, msg_n = run_script_in_sandbox(net_script, data_files=[], timeout_seconds=10, max_ram_mb=512)
    assert ok_n is False and "Network access disabled" in msg_n

    # 5c. Integración REP-01..05 en paquete RS con cadena rota, script con ruta absoluta y licencia CC-BY-ND
    pkg_dir = tmp_path / "rep_pkg"
    pkg_dir.mkdir()
    (pkg_dir / "manuscript.md").write_text(
        "# Systematic Review and Meta-Analysis of Statins\n\n"
        "Authors: Luis Paredes\nAffiliation: Universidad de Chile\n\n"
        "## Methods\n"
        "Two independent reviewers searched PubMed and Embase using search string: (\"statin\" AND OR \"lipid\") AND (.\n"
        "Code is hosted at https://github.com/example/statin-meta under a CC-BY-ND license.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n1. Page M (2021). PRISMA. BMJ. doi: 10.1136/bmj.n71.\n",
        encoding="utf-8",
    )
    (pkg_dir / "meta.py").write_text(
        "import random\npath = '/Users/alice/Desktop/raw.csv'\nval = random.randint(1, 10)\n",
        encoding="utf-8",
    )
    (pkg_dir / "summary.csv").write_text("mean,sd\n10.2,1.5\n11.0,1.8\n", encoding="utf-8")

    # Sin --run-sandbox: REP-05 debe quedar en rules_not_verified (opt-in estricto)
    m_off, _ = run_audit(input_path=pkg_dir, out_dir=tmp_path / "out_rep_off", run_sandbox=False, fixed_timestamp="2026-01-01T00:00:00Z")
    rules_off = {f["rule_id"] for f in m_off.findings}
    assert {"REP-01", "REP-02", "REP-03", "REP-04"} <= rules_off
    assert any(nv["rule_id"] == "REP-05" and nv["reason_code"] == "SANDBOX_OPT_IN_INACTIVO" for nv in m_off.rules_not_verified)

    # Con --run-sandbox: REP-05 se ejecuta en sandbox aislado
    m_sb, _ = run_audit(input_path=pkg_dir, out_dir=tmp_path / "out_rep_sb", run_sandbox=True, fixed_timestamp="2026-01-01T00:00:00Z")
    assert any(f["rule_id"] == "REP-05" for f in m_sb.findings)


# ---------------------------------------------------------------------------
# 6. Writing (RED-01 tortured phrases, RED-02 AI + LLM exception, RED-03, RED-04)
# ---------------------------------------------------------------------------

def test_writing_red01_red02_llm_exception_and_red04(tmp_path: Path) -> None:
    # 6a. Paper mill con tortured phrases + resto IA sin editar + abreviatura indefinida + contradicción N
    ms_bad = tmp_path / "papermill.md"
    ms_bad.write_text(
        "# Study of Bosom Peril Using Counterfeit Consciousness\n\n"
        "Authors: Test Author\nAffiliation: Test Institute\n\n"
        "## Abstract\n"
        "We enrolled 200 patients to evaluate XYZZQ biomarkers in bosom peril using irregular woodland models.\n\n"
        "## Methods\n"
        "Certainly! Here is the revised methods section. As an AI language model, I cannot verify clinical data. "
        "The XYZZQ score was computed alongside XYZZQ index and XYZZQ ratio.\n\n"
        "## Results\n"
        "In total we analyzed 120 patients with XYZZQ markers.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n1. Cabanac G (2021). Tortured phrases. Scientometrics. doi: 10.1007/s11192-021-04056-0.\n",
        encoding="utf-8",
    )
    m_bad, _ = run_audit(input_path=ms_bad, out_dir=tmp_path / "out_red_bad", fixed_timestamp="2026-01-01T00:00:00Z")
    by_rule = {f["rule_id"]: f for f in m_bad.findings}
    assert "RED-01" in by_rule
    assert by_rule["RED-01"]["severity"] == "ADVERTENCIA"
    assert by_rule["RED-01"]["maturity"] == "EXPERIMENTAL"
    assert by_rule["RED-01"]["pattern_class"] == "FALLO_METODOLOGICO_O_REPORTE"
    assert by_rule["RED-01"]["human_review_required"] is True
    assert "RED-02" in by_rule
    assert by_rule["RED-02"]["severity"] == "ADVERTENCIA"
    assert by_rule["RED-02"]["maturity"] == "EXPERIMENTAL"
    assert by_rule["RED-02"]["pattern_class"] == "FALLO_METODOLOGICO_O_REPORTE"
    assert by_rule["RED-02"]["human_review_required"] is True
    assert "RED-04" in by_rule
    assert m_bad.triage_level != TriageLevel.ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD.value
    assert m_bad.exit_code == 2

    # 6b. Excepción contextual RED-02: estudio evaluando ChatGPT que cita textualmente una salida entre comillas
    ms_llm = tmp_path / "llm_eval.md"
    ms_llm.write_text(
        "# Evaluation of ChatGPT Responses on Clinical Triage: A Narrative Review\n\n"
        "Authors: Daniela Ortiz\nAffiliation: Hospital Clínico\n\n"
        "## Abstract\n"
        "The aim of this narrative review is the evaluation of large language models and ChatGPT responses in medicine.\n\n"
        "## Methods\n"
        "Literature search in PubMed between 2022 and 2025.\n\n"
        "## Results\n"
        "When prompted for medical advice, the model frequently replied: \"As an AI language model, I cannot provide a diagnosis\".\n\n"
        "## Discussion\n"
        "Limitations and contradictory evidence were noted across benchmarks.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None. Generative AI: Evaluated as study object.\n\n"
        "## References\n1. Kung TH (2023). Performance of ChatGPT on USMLE. PLOS Digit Health. doi: 10.1371/journal.pdig.0000198.\n",
        encoding="utf-8",
    )
    m_llm, _ = run_audit(input_path=ms_llm, out_dir=tmp_path / "out_red_llm", fixed_timestamp="2026-01-01T00:00:00Z")
    red02_list = [f for f in m_llm.findings if f["rule_id"] == "RED-02"]
    assert len(red02_list) == 1
    assert red02_list[0]["severity"] == "INFORMATIVO"
    assert red02_list[0]["pattern_class"] == "NEUTRO_INFORMATIVO"
    assert m_llm.counts_by_severity["CRITICO"] == 0
    assert m_llm.exit_code == 0
