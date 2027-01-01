"""Pruebas deterministas para NUM-09, índice Retraction Watch (--rw-index / PWA) y PHRASE_WHITELIST en RED-01."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from health_audit.checks import writing as writing_mod
from health_audit.checks.statistics import detect_duplicate_numeric_sequences
from health_audit.checks.writing import PHRASE_WHITELIST, run_writing_checks
from health_audit.cli import main as cli_main
from health_audit.cli import run_audit
from health_audit.ingest.loader import LoadedPackage, ManuscriptTable
from health_audit.manifest import load_catalog_manifest, load_config
from health_audit.models import Maturity, PatternClass, Severity
from health_audit.pwa_runner import run_pwa_audit

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_build_rw_module():
    script_path = REPO_ROOT / "scripts" / "build_rw_index.py"
    spec = importlib.util.spec_from_file_location("build_rw_index", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_dummy_pkg(
    name: str = "paper.md",
    text: str = "",
    tables: list[ManuscriptTable] | None = None,
) -> LoadedPackage:
    return LoadedPackage(
        input_root=Path("."),
        manuscript_path=Path(name),
        manuscript_name=name,
        file_format="md",
        pdf_backend=None,
        pages=[],
        full_text=text,
        language="en",
        is_scanned_pdf=False,
        avg_chars_per_page=float(len(text)),
        sections={"body": text},
        manuscript_tables=tables or [],
        tabular_datasets=[],
        scripts=[],
        supplementary_files=[],
        all_input_files=[],
    )


# ---------------------------------------------------------------------------
# 1. NUM-09: Secuencias numéricas duplicadas
# ---------------------------------------------------------------------------


def test_num09_detects_repeated_decimal_sequence_across_paragraphs() -> None:
    body = (
        "Methods and cohort A baseline results.\n\n"
        "In Cohort A, biomarker concentrations were 12.45, 3.18, 44.72, 6.09, and 0.017 across five timepoints.\n\n"
        "In Cohort B (independent replication), values were 12.45, 3.18, 44.72, 6.09, and 0.017 across five timepoints."
    )
    pkg = _make_dummy_pkg(text=body)
    findings = detect_duplicate_numeric_sequences(pkg, body)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "NUM-09"
    assert f.severity == Severity.ADVERTENCIA.value
    assert f.maturity == Maturity.EXPERIMENTAL.value
    assert f.pattern_class == PatternClass.FALLO_METODOLOGICO_O_REPORTE.value
    assert f.human_review_required is True
    assert "12.45, 3.18, 44.72, 6.09, 0.017" in f.evidence
    assert "Cohort A" in f.evidence and "Cohort B" in f.evidence


def test_num09_detects_repeated_numeric_sequence_across_table_rows() -> None:
    tbl = ManuscriptTable(
        caption="Table 2. Subgroup outcomes",
        headers=["Group", "Mean", "SD", "Median", "IQR", "p"],
        rows=[
            ["Drug X", "14.32", "2.81", "13.90", "4.15", "0.024"],
            ["Placebo", "14.32", "2.81", "13.90", "4.15", "0.024"],
        ],
    )
    pkg = _make_dummy_pkg(text="Summary without raw table.", tables=[tbl])
    findings = detect_duplicate_numeric_sequences(pkg, "Summary without raw table.")
    assert len(findings) == 1
    assert findings[0].rule_id == "NUM-09"
    assert "14.32, 2.81, 13.90, 4.15, 0.024" in findings[0].evidence


def test_num09_ignores_years_monotonic_sequences_pages_and_citations() -> None:
    body = (
        "Historical enrollment occurred in 2018, 2019, 2020, 2021, 2022, and 2023 [1, 2, 3, 4, 5], pp. 10-15. "
        "Calibration grid used 0.1, 0.2, 0.3, 0.4, 0.5 and 1, 2, 3, 4, 5.\n\n"
        "Follow-up waves ran in 2018, 2019, 2020, 2021, 2022, and 2023 [1, 2, 3, 4, 5], pp. 10-15. "
        "Validation grid also used 0.1, 0.2, 0.3, 0.4, 0.5 and 1, 2, 3, 4, 5."
    )
    pkg = _make_dummy_pkg(text=body)
    findings = detect_duplicate_numeric_sequences(pkg, body)
    assert findings == []


# ---------------------------------------------------------------------------
# 2. Retraction Watch index builder + Reinstatement + --rw-index + PWA
# ---------------------------------------------------------------------------


_SAMPLE_RW_CSV = """Record ID,Title,Subject,Institution,Journal,Publisher,Country,Author,URLS,ArticleType,RetractionDate,RetractionDOI,RetractionPubMedID,OriginalPaperDate,OriginalPaperDOI,OriginalPaperPubMedID,RetractionNature,Reason,Paywalled,Notes
101,Active Retracted Paper,Bio,Univ A,J Med,Pub,US,Doe J,,Research Article,5/14/2023 0:00,10.1234/ret.101,,1/10/2020 0:00,10.1234/retracted.2024.01,,Retraction,+Duplication of Image;,No,
102,Reinstated Paper,Bio,Univ B,J Clin,Pub,UK,Roe A,,Research Article,1/10/2023 0:00,10.1234/ret.102,,2/15/2021 0:00,10.1234/reinstated.2024.02,,Retraction,+Error in Data;,No,
103,Reinstated Paper,Bio,Univ B,J Clin,Pub,UK,Roe A,,Research Article,6/15/2024 0:00,10.1234/rein.103,,2/15/2021 0:00,10.1234/reinstated.2024.02,,Reinstatement,+Error by Journal/Publisher;,No,
104,Re-retracted Paper,Bio,Univ C,J Onc,Pub,DE,Kim S,,Research Article,5/1/2023 0:00,10.1234/rein.104,,3/1/2020 0:00,10.1234/reretracted.2024.03,,Reinstatement,+Publisher Error;,No,
105,Re-retracted Paper,Bio,Univ C,J Onc,Pub,DE,Kim S,,Research Article,9/20/2024 0:00,10.1234/ret.105,,3/1/2020 0:00,10.1234/reretracted.2024.03,,Retraction,+Falsification/Fabrication of Data;,No,
106,EoC Paper,Bio,Univ D,J Neuro,Pub,FR,Lee M,,Research Article,4/2/2024 0:00,10.1234/eoc.106,,1/1/2022 0:00,10.1234/eoc.2024.04,,Expression of Concern,+Concerns/Issues About Data;,No,
107,Correction Paper,Bio,Univ E,J Card,Pub,ES,Gomez R,,Research Article,7/8/2024 0:00,10.1234/cor.107,,1/1/2022 0:00,10.1234/corr.2024.05,,Correction,+Error in Text;,No,
"""


def test_build_rw_index_handles_reinstatement_and_is_deterministic(tmp_path: Path) -> None:
    mod = _load_build_rw_module()
    idx, meta = mod.build_rw_index_from_csv(
        _SAMPLE_RW_CSV,
        source_url="unit-test.csv",
        snapshot_date="2026-12-31",
    )

    dois = idx["dois"]
    assert dois["10.1234/retracted.2024.01"]["status"] == "RETRACTED"
    assert dois["10.1234/retracted.2024.01"]["date"] == "2023-05-14"
    # Reinstatement posterior a Retraction revoca la retractación activa
    assert dois["10.1234/reinstated.2024.02"]["status"] == "REINSTATED"
    assert dois["10.1234/reinstated.2024.02"]["date"] == "2024-06-15"
    # Retraction posterior a Reinstatement vuelve a marcar RETRACTED
    assert dois["10.1234/reretracted.2024.03"]["status"] == "RETRACTED"
    assert dois["10.1234/reretracted.2024.03"]["date"] == "2024-09-20"
    assert dois["10.1234/eoc.2024.04"]["status"] == "EXPRESSION_OF_CONCERN"
    assert dois["10.1234/corr.2024.05"]["status"] == "CORRECTION"

    dir1 = tmp_path / "run1"
    dir2 = tmp_path / "run2"
    m1 = mod.write_rw_index_files(idx, meta, dir1)
    m2 = mod.write_rw_index_files(idx, meta, dir2)
    assert m1["sha256_gz"] == m2["sha256_gz"]
    assert (dir1 / "rw_index.json.gz").read_bytes() == (dir2 / "rw_index.json.gz").read_bytes()


def test_cli_rw_index_flag_and_reinstatement_behavior(tmp_path: Path) -> None:
    mod = _load_build_rw_module()
    idx, meta = mod.build_rw_index_from_csv(
        _SAMPLE_RW_CSV,
        source_url="unit-test.csv",
        snapshot_date="2026-12-31",
    )
    rw_dir = tmp_path / "rw_data"
    mod.write_rw_index_files(idx, meta, rw_dir)
    rw_gz = rw_dir / "rw_index.json.gz"

    base_text = (
        "# Clinical Observational Study\n"
        "Author: Elena Torres, ORCID: 0000-0002-1825-0097\n\n"
        "## Methods\n"
        "Observational cohort with IRB approval IRB-2025-99 and informed consent. "
        "Funding: Public grant. Conflict of interest: None declared.\n\n"
        "## Results\n"
        "Prior evidence [1] confirmed the baseline model.\n\n"
        "## References\n"
        "{ref_line}\n"
    )

    # Caso A: cita un DOI que tuvo Retraction seguida de Reinstatement -> NO debe disparar REF-02a y REF-02a pasa!
    ms_reinstated = tmp_path / "reinstated_case.md"
    ms_reinstated.write_text(
        base_text.format(ref_line="1. Roe A. Reinstated clinical study. J Clin. 2021;12:1-9. doi:10.1234/reinstated.2024.02"),
        encoding="utf-8",
    )
    out_a = tmp_path / "out_a"
    rc = cli_main([
        "run",
        "--input", str(ms_reinstated),
        "--out", str(out_a),
        "--offline",
        "--rw-index", str(rw_gz),
        "--fixed-timestamp", "2026-12-31T00:00:00Z",
    ])
    assert rc in (0, 2)
    m_a_files = list(out_a.glob("*/audit_manifest.json"))
    assert len(m_a_files) == 1
    m_a = json.loads(m_a_files[0].read_text(encoding="utf-8"))
    assert not any(f["rule_id"] == "REF-02a" for f in m_a["findings"])
    assert "REF-02a" in m_a["rules_passed"]
    assert not any(nv["rule_id"] == "REF-02a" for nv in m_a["rules_not_verified"])
    rw_cat = [c for c in m_a["catalog_versions"] if c["name"] == "retraction_watch_snapshot"][0]
    assert rw_cat["scope"] == "full-retraction-watch-index"
    assert rw_cat["snapshot_date"] == "2026-12-31"

    # Caso B: cita un DOI retractado activo (fuera de la semilla de 6 DOIs) -> dispara REF-02a CRITICO
    ms_retracted = tmp_path / "retracted_case.md"
    ms_retracted.write_text(
        base_text.format(ref_line="1. Doe J. Active retracted clinical study. J Med. 2020;8:1-9. doi:10.1234/retracted.2024.01"),
        encoding="utf-8",
    )
    manifest_b, _ = run_audit(
        input_path=ms_retracted,
        out_dir=tmp_path / "out_b",
        online=False,
        rw_index_path=rw_gz,
        fixed_timestamp="2026-12-31T00:00:00Z",
    )
    ref02a_hits = [f for f in manifest_b.findings if f["rule_id"] == "REF-02a"]
    assert len(ref02a_hits) == 1
    assert ref02a_hits[0]["severity"] == Severity.CRITICO.value
    assert "10.1234/retracted.2024.01" in ref02a_hits[0]["location"]

    # Caso C: fallback seguro cuando --rw-index apunta a un archivo inexistente
    manifest_c, _ = run_audit(
        input_path=ms_reinstated,
        out_dir=tmp_path / "out_c",
        online=False,
        rw_index_path=tmp_path / "does_not_exist.json.gz",
        fixed_timestamp="2026-12-31T00:00:00Z",
    )
    nv_c = {item["rule_id"]: item for item in manifest_c.rules_not_verified}
    assert nv_c["REF-02a"]["reason_code"] == "OFFLINE_CURATED_SEED_ONLY"

    # Caso D: PWA-Core cargando rw_index_bytes en memoria detecta retractación offline
    pwa_res = run_pwa_audit(
        {"paper.md": ms_retracted.read_bytes()},
        rw_index_bytes=rw_gz.read_bytes(),
        fixed_timestamp="2026-12-31T00:00:00Z",
    )
    assert any(f["rule_id"] == "REF-02a" for f in pwa_res["manifest"]["findings"])


# ---------------------------------------------------------------------------
# 3. RED-01: PHRASE_WHITELIST, límites de guion y diccionario ampliado
# ---------------------------------------------------------------------------


def test_red01_phrase_whitelist_and_hyphen_boundaries(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg, _ = load_config()
    legit_text = (
        "Methods: We applied machine learning and deep learning with random effect modeling to evaluate "
        "mental health, brain organization, feedback processing, facial expression processing, and "
        "self-regulated learning in a control group. We reported effect size and 95% confidence interval "
        "for every malignant growth endpoint. Non-profound learning and quasi-cell passing were excluded."
    )
    pkg = _make_dummy_pkg(text=legit_text)

    # Incluso si se inyectan términos de la whitelist o sub-frases tras guion, RED-01 debe respetarlos
    mocked_lexicon = [
        {"phrase": "machine learning", "standard_term": "machine learning"},
        {"phrase": "malignant growth", "standard_term": "cancer"},
        {"phrase": "regulated learning", "standard_term": "learning"},
        {"phrase": "profound learning", "standard_term": "deep learning"},
        {"phrase": "cell passing", "standard_term": "cell death"},
    ]
    monkeypatch.setattr(writing_mod, "_load_tortured_phrases", lambda: mocked_lexicon)

    findings, _, passed, _, _ = run_writing_checks(
        pkg=pkg,
        anonymized_text=legit_text,
        anonymized_sections={"methods": legit_text},
        design="Observacional",
        config=cfg,
    )
    red01 = [f for f in findings if f.rule_id == "RED-01"]
    assert red01 == []
    assert "RED-01" in passed


def test_red01_expanded_catalog_detects_real_tortured_phrases_and_verifies_sha256() -> None:
    cfg, _ = load_config()
    catalogs, _ = load_catalog_manifest()
    tp_cat = [c for c in catalogs if c["name"] == "tortured_phrases"][0]
    assert tp_cat["sha256_verified"] is True
    assert tp_cat["record_count"] >= 120

    tp_data = json.loads((REPO_ROOT / "src" / "health_audit" / "resources" / "tortured_phrases.json").read_text(encoding="utf-8"))
    for entry in tp_data["phrases"]:
        assert entry["phrase"].strip().lower() not in PHRASE_WHITELIST

    bad_text = (
        "Results: Bosom malignant growth samples analyzed via western smear and attractive reverberation imaging "
        "yielded a narrow certainty stretch."
    )
    pkg = _make_dummy_pkg(text=bad_text)
    findings, _, _, _, _ = run_writing_checks(
        pkg=pkg,
        anonymized_text=bad_text,
        anonymized_sections={"results": bad_text},
        design="Observacional",
        config=cfg,
    )
    red01 = [f for f in findings if f.rule_id == "RED-01"]
    assert len(red01) >= 4
    for f in red01:
        assert f.severity == Severity.ADVERTENCIA.value
        assert f.maturity == Maturity.EXPERIMENTAL.value
        assert f.pattern_class == PatternClass.FALLO_METODOLOGICO_O_REPORTE.value
        assert f.human_review_required is True
