"""Pruebas unitarias deterministas para REF-02c (--trace-zombie-lineage)."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

from health_audit.cli import build_parser, run_audit
from health_audit.ingest.security import HttpResponseData


def _fake_dns(_host: str) -> list[str]:
    return ["93.184.216.34"]


def _write_rw_index(path: Path, dois_map: dict[str, dict[str, Any]]) -> Path:
    payload = {
        "metadata": {
            "source": "Synthetic Retraction Watch Test Index",
            "scope": "full-retraction-watch-index",
            "version": "2026-07-01-test",
            "snapshot_date": "2026-07-01",
            "unique_dois": len(dois_map),
        },
        "dois": dois_map,
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    with gzip.GzipFile(filename="", mode="wb", fileobj=path.open("wb"), mtime=0) as gz:
        gz.write(raw)
    return path


def _make_manuscript(tmp_path: Path, name: str, references_lines: list[str]) -> Path:
    body = (
        "Title: Clinical observational evaluation of biomarker outcomes\n\n"
        "Abstract\n"
        "This observational study evaluates clinical biomarker trajectories in adult patients [1].\n\n"
        "Methods\n"
        "Ethics committee approval was obtained and all participants provided informed consent.\n"
        "Data were analyzed deterministically following standard procedures.\n\n"
        "Results\n"
        "A total of 40 patients were evaluated across follow-up visits.\n\n"
        "Discussion\n"
        "Findings align with prior observational literature.\n\n"
        "References\n"
        + "\n".join(references_lines)
        + "\n"
    )
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return p


def _make_crossref_transport(
    crossref_by_doi: dict[str, dict[str, Any]],
    call_log: list[str] | None = None,
):
    def transport(url: str, headers: dict[str, str], timeout: int) -> HttpResponseData:
        if call_log is not None:
            call_log.append(url)
        if url.startswith("https://api.crossref.org/works/"):
            raw_doi = url.split("https://api.crossref.org/works/", 1)[1].lower()
            for doi_key, msg in crossref_by_doi.items():
                if raw_doi == doi_key.lower():
                    body = json.dumps({"status": "ok", "message": msg}).encode("utf-8")
                    return HttpResponseData(
                        status_code=200,
                        headers={"Content-Type": "application/json"},
                        body=body,
                        final_url=url,
                    )
            return HttpResponseData(status_code=404, headers={}, body=b"{}", final_url=url)
        return HttpResponseData(status_code=404, headers={}, body=b"{}", final_url=url)

    return transport


def _assert_disjoint_rule_sets(manifest_dict: dict[str, Any]) -> None:
    finding_ids = {
        f["rule_id"]
        for f in manifest_dict["findings"]
        if f["severity"] in ("CRITICO", "ADVERTENCIA")
    }
    passed = set(manifest_dict["rules_passed"])
    na = set(manifest_dict["rules_not_applicable"])
    nv = {item["rule_id"] for item in manifest_dict["rules_not_verified"]}

    assert passed.isdisjoint(na)
    assert passed.isdisjoint(nv)
    assert na.isdisjoint(nv)
    assert finding_ids.isdisjoint(passed)
    assert finding_ids.isdisjoint(na)


def test_ref02c_disabled_by_default_goes_to_not_applicable(tmp_path: Path) -> None:
    """1. Con bandera desactivada (default), REF-02c va a rules_not_applicable y no hace red extra."""
    parser = build_parser()
    parsed_default = parser.parse_args(["run", "--input", "in.txt", "--out", "out"])
    assert parsed_default.trace_zombie_lineage is False

    parsed_enabled = parser.parse_args(["run", "--input", "in.txt", "--out", "out", "--trace-zombie-lineage"])
    assert parsed_enabled.trace_zombie_lineage is True

    ms = _make_manuscript(
        tmp_path,
        "ms_default.txt",
        ["1. Smith J. Biomarker cohort evaluation. J Clin Med. 2023;10(1):1-9. doi:10.1000/b.post"],
    )
    calls: list[str] = []
    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_default",
        online=False,
        trace_zombie_lineage=False,
        fixed_timestamp="2026-07-01T00:00:00Z",
        generate_email_draft=False,
        http_transport=_make_crossref_transport({}, call_log=calls),
        dns_resolver=_fake_dns,
    )
    m = manifest.to_dict()
    assert calls == []
    assert "REF-02c" in m["rules_not_applicable"]
    assert "REF-02c" not in m["rules_executed"]
    assert "REF-02c" not in m["rules_passed"]
    assert not any(nv["rule_id"] == "REF-02c" for nv in m["rules_not_verified"])
    assert not any(f["rule_id"] == "REF-02c" for f in m["findings"])
    _assert_disjoint_rule_sets(m)


def test_ref02c_enabled_offline_goes_to_not_verified(tmp_path: Path) -> None:
    """2. Con bandera activa en modo --offline, REF-02c va a rules_not_verified."""
    ms = _make_manuscript(
        tmp_path,
        "ms_offline.txt",
        ["1. Smith J. Biomarker cohort evaluation. J Clin Med. 2023;10(1):1-9. doi:10.1000/b.post"],
    )
    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_offline",
        online=False,
        trace_zombie_lineage=True,
        fixed_timestamp="2026-07-01T00:00:00Z",
        generate_email_draft=False,
        dns_resolver=_fake_dns,
    )
    m = manifest.to_dict()
    nv_by_rule = {item["rule_id"]: item for item in m["rules_not_verified"]}
    assert "REF-02c" in nv_by_rule
    assert nv_by_rule["REF-02c"]["reason_code"] == "MODO_OFFLINE"
    assert "REF-02c" not in m["rules_passed"]
    assert "REF-02c" not in m["rules_not_applicable"]
    assert not any(f["rule_id"] == "REF-02c" for f in m["findings"])
    _assert_disjoint_rule_sets(m)


def test_ref02c_post_retraction_in_b_emits_informative_finding_without_extra_http(tmp_path: Path) -> None:
    """3. Caso POST_RETRACTACION_EN_B emite INFORMATIVO/EXPERIMENTAL/NEUTRO_INFORMATIVO con 0 peticiones HTTP extra."""
    ms = _make_manuscript(
        tmp_path,
        "ms_post.txt",
        ["1. Smith J. Biomarker cohort evaluation. J Clin Med. 2023;10(1):1-9. doi:10.1000/b.post"],
    )
    rw_path = _write_rw_index(
        tmp_path / "rw_post.json.gz",
        {
            "10.1000/r.retracted": {
                "status": "RETRACTED",
                "date": "2020-06-04",
                "reason": "Concerns/Issues About Data",
                "notices": [{"nature": "Retraction", "date": "2020-06-04"}],
            }
        },
    )
    crossref_db = {
        "10.1000/b.post": {
            "DOI": "10.1000/b.post",
            "title": ["Biomarker cohort evaluation"],
            "author": [{"family": "Smith"}],
            "published-print": {"date-parts": [[2023, 5, 10]]},
            "reference": [
                {"DOI": "10.1000/clean.ref"},
                {"DOI": "https://doi.org/10.1000/R.RETRACTED"},
            ],
        }
    }
    calls: list[str] = []
    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_post",
        online=True,
        trace_zombie_lineage=True,
        rw_index_path=rw_path,
        fixed_timestamp="2026-07-01T00:00:00Z",
        generate_email_draft=False,
        http_transport=_make_crossref_transport(crossref_db, call_log=calls),
        dns_resolver=_fake_dns,
    )
    m = manifest.to_dict()
    ref02c_findings = [f for f in m["findings"] if f["rule_id"] == "REF-02c"]
    assert len(ref02c_findings) == 1
    f = ref02c_findings[0]
    assert f["severity"] == "INFORMATIVO"
    assert f["maturity"] == "EXPERIMENTAL"
    assert f["pattern_class"] == "NEUTRO_INFORMATIVO"
    assert f["human_review_required"] is True
    assert "POST_RETRACTACION_EN_B" in f["evidence"]
    assert "10.1000/b.post" in f["evidence"]
    assert "10.1000/r.retracted" in f["evidence"]
    assert "2020-06-04" in f["evidence"]
    assert "is_synthesis_or_guideline=False" in f["evidence"]
    assert "REF-02c" not in m["rules_passed"]
    assert "REF-02c" in m["rules_executed"]
    # Verificar 0 peticiones HTTP adicionales para R (solo se consultó B en Crossref)
    assert len(calls) == 1
    assert "10.1000/b.post" in calls[0]
    assert not any("r.retracted" in u.lower() for u in calls)
    _assert_disjoint_rule_sets(m)


def test_ref02c_pre_retraction_uncorrected_meta_analysis_and_corrected_variant(tmp_path: Path) -> None:
    """4. Caso PRE_RETRACTACION_SIN_CORRECCION_EN_B en metaanálisis: años sin corrección, síntesis=True y redacción objetiva."""
    ms = _make_manuscript(
        tmp_path,
        "ms_pre_meta.txt",
        [
            "1. Lopez M. A systematic review and meta-analysis of biomarker outcomes. Med Rev. 2019;12(2):10-22. doi:10.1000/b.meta",
            "2. Chen L. Clinical guideline on biomarker screening. Clin Guide. 2019;4(1):1-15. doi:10.1000/b.corrected",
        ],
    )
    rw_path = _write_rw_index(
        tmp_path / "rw_pre.json.gz",
        {
            "10.1000/r.old": {
                "status": "RETRACTED",
                "date": "2021-01-01",
                "reason": "Duplication of Image",
                "notices": [{"nature": "Retraction", "date": "2021-01-01"}],
            }
        },
    )
    crossref_db = {
        "10.1000/b.meta": {
            "DOI": "10.1000/b.meta",
            "title": ["A systematic review and meta-analysis of biomarker outcomes"],
            "author": [{"family": "Lopez"}],
            "published-print": {"date-parts": [[2019, 3, 15]]},
            "reference": [{"DOI": "10.1000/r.old"}],
        },
        "10.1000/b.corrected": {
            "DOI": "10.1000/b.corrected",
            "title": ["Clinical guideline on biomarker screening"],
            "author": [{"family": "Chen"}],
            "published-print": {"date-parts": [[2019, 6, 1]]},
            "updated-by": [
                {
                    "type": "correction",
                    "label": "Correction",
                    "DOI": "10.1000/b.corrected.erratum",
                    "updated": {"date-parts": [[2022, 4, 10]]},
                }
            ],
            "reference": [{"DOI": "10.1000/r.old"}],
        },
    }
    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_pre_meta",
        online=True,
        trace_zombie_lineage=True,
        rw_index_path=rw_path,
        fixed_timestamp="2026-07-01T00:00:00Z",
        generate_email_draft=False,
        http_transport=_make_crossref_transport(crossref_db),
        dns_resolver=_fake_dns,
    )
    m = manifest.to_dict()
    ref02c_findings = [f for f in m["findings"] if f["rule_id"] == "REF-02c"]
    assert len(ref02c_findings) == 2

    by_b = {f["location"]: f for f in ref02c_findings}
    f_meta = by_b["Linaje bibliográfico (DOI B: 10.1000/b.meta)"]
    assert f_meta["severity"] == "INFORMATIVO"
    assert f_meta["maturity"] == "EXPERIMENTAL"
    assert f_meta["pattern_class"] == "NEUTRO_INFORMATIVO"
    assert f_meta["human_review_required"] is True
    assert "PRE_RETRACTACION_SIN_CORRECCION_EN_B" in f_meta["evidence"]
    # (2026-07-01 - 2021-01-01) = 2007 días / 365.25 = 5.4948 -> 5.5 años
    assert "years_uncorrected_since_retraction=5.5" in f_meta["evidence"]
    assert "is_synthesis_or_guideline=True" in f_meta["evidence"]
    assert "sigue activo en la literatura sin corrección registrada" in f_meta["evidence"]
    # META-04: redacción estrictamente objetiva sin acusaciones
    low_ev = f_meta["evidence"].lower()
    assert "fraude" not in low_ev
    assert "deshonesta" not in low_ev

    f_corr = by_b["Linaje bibliográfico (DOI B: 10.1000/b.corrected)"]
    assert "PRE_RETRACTACION_CON_CORRECCION_EN_B" in f_corr["evidence"]
    assert "is_synthesis_or_guideline=True" in f_corr["evidence"]
    assert "years_uncorrected_since_retraction" not in f_corr["evidence"]
    _assert_disjoint_rule_sets(m)


def test_ref02c_excludes_reinstated_and_correction_and_passes(tmp_path: Path) -> None:
    """5. Exclusión obligatoria de R en estado REINSTATED o CORRECTION puro -> REF-02c en rules_passed."""
    ms = _make_manuscript(
        tmp_path,
        "ms_reinstated.txt",
        ["1. Patel R. Cohort follow-up study. Health Sci. 2024;8(3):50-58. doi:10.1000/b.clean"],
    )
    rw_path = _write_rw_index(
        tmp_path / "rw_reinstated.json.gz",
        {
            "10.1000/r.reinstated": {
                "status": "REINSTATED",
                "date": "2022-08-01",
                "reason": "Error by Journal/Publisher",
                "notices": [
                    {"nature": "Retraction", "date": "2021-02-01"},
                    {"nature": "Reinstatement", "date": "2022-08-01"},
                ],
            },
            "10.1000/r.correction": {
                "status": "CORRECTION",
                "date": "2023-01-15",
                "reason": "Typographical Error",
                "notices": [{"nature": "Correction", "date": "2023-01-15"}],
            },
        },
    )
    crossref_db = {
        "10.1000/b.clean": {
            "DOI": "10.1000/b.clean",
            "title": ["Cohort follow-up study"],
            "author": [{"family": "Patel"}],
            "published-print": {"date-parts": [[2024, 2, 10]]},
            "reference": [
                {"DOI": "10.1000/r.reinstated"},
                {"DOI": "10.1000/r.correction"},
            ],
        }
    }
    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out_reinstated",
        online=True,
        trace_zombie_lineage=True,
        rw_index_path=rw_path,
        fixed_timestamp="2026-07-01T00:00:00Z",
        generate_email_draft=False,
        http_transport=_make_crossref_transport(crossref_db),
        dns_resolver=_fake_dns,
    )
    m = manifest.to_dict()
    assert not any(f["rule_id"] == "REF-02c" for f in m["findings"])
    assert "REF-02c" in m["rules_executed"]
    assert "REF-02c" in m["rules_passed"]
    assert "REF-02c" not in m["rules_not_applicable"]
    assert not any(nv["rule_id"] == "REF-02c" for nv in m["rules_not_verified"])
    _assert_disjoint_rule_sets(m)


def test_ref02c_determinism_independent_of_reference_order(tmp_path: Path) -> None:
    """6. Dos corridas con distinto orden de referencias devuelven exactamente el mismo orden de hallazgos y ancestros."""
    ref_alpha = "1. Alpha A. Biomarker synthesis study. J Med. 2023;5(1):1-10. doi:10.1000/b.alpha"
    ref_zeta = "2. Zeta Z. Secondary biomarker evaluation. J Med. 2022;4(2):20-30. doi:10.1000/b.zeta"

    ms_order1 = _make_manuscript(tmp_path, "ms_order1.txt", [ref_alpha, ref_zeta])
    ms_order2 = _make_manuscript(
        tmp_path,
        "ms_order2.txt",
        [
            "1. Zeta Z. Secondary biomarker evaluation. J Med. 2022;4(2):20-30. doi:10.1000/b.zeta",
            "2. Alpha A. Biomarker synthesis study. J Med. 2023;5(1):1-10. doi:10.1000/b.alpha",
        ],
    )

    rw_path = _write_rw_index(
        tmp_path / "rw_det.json.gz",
        {
            "10.1000/r.001": {"status": "RETRACTED", "date": "2020-01-10", "reason": "Data Error"},
            "10.1000/r.002": {"status": "RETRACTED", "date": "2021-05-20", "reason": "Image Issue"},
            "10.1000/r.003": {"status": "RETRACTED", "date": "2020-11-11", "reason": "Statistical Issue"},
        },
    )

    # Incluso invirtiendo el orden de message.reference[] en Crossref entre corrida 1 y corrida 2
    crossref_db_1 = {
        "10.1000/b.alpha": {
            "DOI": "10.1000/b.alpha",
            "title": ["Biomarker synthesis study"],
            "author": [{"family": "Alpha"}],
            "published-print": {"date-parts": [[2023, 3, 1]]},
            "reference": [{"DOI": "10.1000/r.002"}, {"DOI": "10.1000/r.001"}],
        },
        "10.1000/b.zeta": {
            "DOI": "10.1000/b.zeta",
            "title": ["Secondary biomarker evaluation"],
            "author": [{"family": "Zeta"}],
            "published-print": {"date-parts": [[2022, 6, 15]]},
            "reference": [{"DOI": "10.1000/r.003"}],
        },
    }
    crossref_db_2 = {
        "10.1000/b.alpha": {
            **crossref_db_1["10.1000/b.alpha"],
            "reference": [{"DOI": "10.1000/r.001"}, {"DOI": "10.1000/r.002"}],
        },
        "10.1000/b.zeta": crossref_db_1["10.1000/b.zeta"],
    }

    m1, _ = run_audit(
        input_path=ms_order1,
        out_dir=tmp_path / "out_det1",
        online=True,
        trace_zombie_lineage=True,
        rw_index_path=rw_path,
        fixed_timestamp="2026-07-01T00:00:00Z",
        generate_email_draft=False,
        http_transport=_make_crossref_transport(crossref_db_1),
        dns_resolver=_fake_dns,
    )
    m2, _ = run_audit(
        input_path=ms_order2,
        out_dir=tmp_path / "out_det2",
        online=True,
        trace_zombie_lineage=True,
        rw_index_path=rw_path,
        fixed_timestamp="2026-07-01T00:00:00Z",
        generate_email_draft=False,
        http_transport=_make_crossref_transport(crossref_db_2),
        dns_resolver=_fake_dns,
    )

    f1 = [f for f in m1.to_dict()["findings"] if f["rule_id"] == "REF-02c"]
    f2 = [f for f in m2.to_dict()["findings"] if f["rule_id"] == "REF-02c"]

    assert len(f1) == 2
    assert f1 == f2
    # Orden por doi_b: b.alpha antes de b.zeta; dentro de b.alpha, r.001 antes de r.002
    assert f1[0]["location"] == "Linaje bibliográfico (DOI B: 10.1000/b.alpha)"
    assert f1[1]["location"] == "Linaje bibliográfico (DOI B: 10.1000/b.zeta)"
    ev_alpha = f1[0]["evidence"]
    assert ev_alpha.index("10.1000/r.001") < ev_alpha.index("10.1000/r.002")
