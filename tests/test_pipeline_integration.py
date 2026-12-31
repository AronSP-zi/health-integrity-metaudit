"""Pruebas de integración end-to-end (fixtures limpios, error honesto, manipulación, mocks API y CLI)."""

from __future__ import annotations

import json
from pathlib import Path

from health_audit.cli import main as cli_main, run_audit
from health_audit.ingest.security import HttpResponseData
from health_audit.models import TriageLevel
from tests.benchmark_gold_standard.run_benchmark import evaluate_gold_standard

FIXTURES_ROOT = Path(__file__).resolve().parent / "fixtures"
MOCKS_PATH = FIXTURES_ROOT / "offline_api_mocks" / "api_mocks.json"


def _make_mock_transport():
    mocks = json.loads(MOCKS_PATH.read_text(encoding="utf-8"))

    def transport(url: str, _headers: dict[str, str], _timeout: int) -> HttpResponseData:
        if url in mocks:
            entry = mocks[url]
            return HttpResponseData(
                status_code=int(entry["status"]),
                headers={"content-type": "application/json"},
                body=json.dumps(entry["body"]).encode("utf-8"),
                final_url=url,
            )
        # Búsqueda inversa vacía por defecto
        if "query.bibliographic=" in url:
            return HttpResponseData(200, {"content-type": "application/json"}, b'{"message":{"items":[]}}', url)
        if "api.openalex.org/works?search=" in url:
            return HttpResponseData(200, {"content-type": "application/json"}, b'{"results":[]}', url)
        return HttpResponseData(404, {"content-type": "application/json"}, b"{}", url)

    return transport


def _public_dns(_host: str) -> list[str]:
    return ["93.184.216.34"]


def test_clean_fixtures_pass_with_zero_false_criticals(tmp_path: Path) -> None:
    """ECA limpio (con imc/egfr y doble apellido), RS con zombie contextualizado, Narrativa y CARE deben ser LIMPIO_O_MENOR (exit 0)."""
    transport = _make_mock_transport()

    # 1. ECA limpio en modo --online con mocks (ORCID hispano + ClinicalTrials + Crossref + DataCite)
    m_eca, _ = run_audit(
        input_path=FIXTURES_ROOT / "synthetic_clean" / "eca_clean",
        out_dir=tmp_path / "out_eca",
        online=True,
        http_transport=transport,
        dns_resolver=_public_dns,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert m_eca.detected_design == "ECA"
    assert m_eca.triage_level == TriageLevel.LIMPIO_O_MENOR.value
    assert m_eca.exit_code == 0
    assert m_eca.counts_by_severity["CRITICO"] == 0
    # Pre-ficha ECA cargó solo jbi_rct y rob2
    scale_ids = [s["scale_id"] for s in m_eca.appraisal_prefill]
    assert scale_ids == ["jbi_rct", "rob2"]

    # 2. RS limpia con cita retractada contextualizada (REF-02b NEUTRO_INFORMATIVO)
    m_rs, _ = run_audit(
        input_path=FIXTURES_ROOT / "synthetic_clean" / "rs_clean_contextual_zombie",
        out_dir=tmp_path / "out_rs",
        online=False,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert m_rs.detected_design == "RS_Metaanalisis"
    assert m_rs.triage_level == TriageLevel.LIMPIO_O_MENOR.value
    assert m_rs.exit_code == 0
    assert any(
        f["rule_id"] == "REF-02b" and f["pattern_class"] == "NEUTRO_INFORMATIVO"
        for f in m_rs.findings
    )
    assert [s["scale_id"] for s in m_rs.appraisal_prefill] == ["jbi_sr", "amstar2"]

    # 3. Revisión narrativa limpia -> SANRA y NUM/SYN en rules_not_applicable
    m_nar, _ = run_audit(
        input_path=FIXTURES_ROOT / "synthetic_clean" / "narrative_clean",
        out_dir=tmp_path / "out_nar",
        online=False,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert m_nar.detected_design == "Revision_narrativa"
    assert m_nar.triage_level == TriageLevel.LIMPIO_O_MENOR.value
    assert "NUM-01" in m_nar.rules_not_applicable
    assert [s["scale_id"] for s in m_nar.appraisal_prefill] == ["sanra"]

    # 4. Reporte de caso CARE limpio -> jbi_case_report
    m_care, _ = run_audit(
        input_path=FIXTURES_ROOT / "synthetic_clean" / "case_report_care_clean",
        out_dir=tmp_path / "out_care",
        online=False,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert m_care.detected_design == "Reporte_de_caso"
    assert m_care.triage_level == TriageLevel.LIMPIO_O_MENOR.value
    assert [s["scale_id"] for s in m_care.appraisal_prefill] == ["jbi_case_report"]


def test_honest_error_fixture_classified_without_high_priority_escalation(tmp_path: Path) -> None:
    """Error honesto aislado (statcheck sin cambio de decisión + centinela 999) NO dispara ALTA_PRIORIDAD."""
    m, _ = run_audit(
        input_path=FIXTURES_ROOT / "synthetic_faulty" / "honest_error_manuscript",
        out_dir=tmp_path / "out_honest",
        online=False,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    rule_ids = {f["rule_id"] for f in m.findings}
    assert "NUM-03" in rule_ids
    assert "TAB-04" in rule_ids
    assert m.triage_level == TriageLevel.LIMPIO_O_MENOR.value
    assert m.exit_code == 0
    for f in m.findings:
        if f["rule_id"] in ("NUM-03", "TAB-04"):
            assert f["pattern_class"] == "PROBABLE_ERROR_HONESTO"


def test_manipulation_package_triggers_all_expected_rules_and_exit_code_3(tmp_path: Path) -> None:
    """Paquete con manipulación/simulación encubierta + mocks API dispara todas las reglas y exit code 3."""
    transport = _make_mock_transport()
    m, run_dir = run_audit(
        input_path=FIXTURES_ROOT / "synthetic_faulty" / "manipulation_package",
        out_dir=tmp_path / "out_manip",
        online=True,
        http_transport=transport,
        dns_resolver=_public_dns,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    assert m.triage_level == TriageLevel.ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD.value
    assert m.exit_code == 3

    by_rule: dict[str, list[dict]] = {}
    for f in m.findings:
        by_rule.setdefault(f["rule_id"], []).append(f)

    # Todas las anomalías inyectadas deben detectarse
    for expected_rule in (
        "ING-05",   # datos previa solicitud
        "ING-06",   # RUT chileno sin anonimizar
        "ING-10",   # ética posterior a reclutamiento
        "ING-11",   # ORCID con checksum inválido + afiliación ausente
        "NUM-01",   # 3 fallos GRIM sistemáticos
        "NUM-05",   # IC 95 % asimétrico
        "REF-01a",  # DOI 404 en Crossref/OpenAlex/DataCite + literatura gris MINSAL sin DOI
        "REF-02a",  # cita zombie afirmativa Mehra 2020
        "TAB-01",   # bloque de 3 filas duplicadas
        "TAB-03",   # microdatos vs tabla del manuscrito
        "TAB-05a",  # script AST np.random.normal
        "TAB-05b",  # precisión de 8 decimales en glucose_mg_dl
    ):
        assert expected_rule in by_rule, f"Regla esperada no disparada: {expected_rule}"

    # Política anti-sesgo REF-01a:
    # - DOI 404 en todas las agencias -> CRITICO + COMPATIBLE_CON_MANIPULACION_O_FABRICACION
    # - Referencia MINSAL sin DOI -> ADVERTENCIA + FALLO_METODOLOGICO_O_REPORTE (nunca manipulación)
    ref01a_list = by_rule["REF-01a"]
    assert any(
        f["severity"] == "CRITICO" and f["pattern_class"] == "COMPATIBLE_CON_MANIPULACION_O_FABRICACION"
        for f in ref01a_list
    )
    assert any(
        f["severity"] == "ADVERTENCIA" and f["pattern_class"] == "FALLO_METODOLOGICO_O_REPORTE"
        for f in ref01a_list
    )

    assert (run_dir / "reporte_autor.html").exists()
    assert (run_dir / "email_draft.txt").exists()


def test_ing05_missing_supplements_and_ref03_self_citation_via_isolated_lane(tmp_path: Path) -> None:
    """Verifica ING-05 (suplementos referenciados ausentes) y REF-03 (autocitación > 35 % desde carril ING-02)."""
    ms = tmp_path / "self_cite.md"
    refs = "\n".join(
        f"{i}. Salinas AB (202{i % 5}). Study {i}. J Health. doi: 10.1000/salinas.{i}."
        if i <= 6
        else f"{i}. OtherAuthor XY (2021). External study {i}. J Health. doi: 10.1000/other.{i}."
        for i in range(1, 13)
    )
    ms.write_text(
        "# Cohort Study\n\n"
        "Authors: Aron Salinas (0009-0004-7046-5564)\n"
        "Affiliation: Universidad de Concepción\n\n"
        "## Methods\n"
        "Ethics committee approved. Informed consent obtained. Power calculation 80%. "
        "Detailed variables appear in Tabla Suplementaria S1.\n\n"
        "## Declarations\n"
        "Funding: None. Conflict of interest: None. Generative AI: None.\n\n"
        f"## References\n{refs}\n",
        encoding="utf-8",
    )

    m, _ = run_audit(input_path=ms, out_dir=tmp_path / "out", fixed_timestamp="2026-01-01T00:00:00Z")
    assert any(f["rule_id"] == "ING-05" and "Suplementos referenciados ausentes" in f["evidence"] for f in m.findings)
    assert any(f["rule_id"] == "REF-03" and "autocitación" in f["evidence"] for f in m.findings)


def test_cli_exit_codes_and_mail_subcommand(tmp_path: Path) -> None:
    """Verifica exit codes CLI (0, 1, 2, 3) y subcomando `health-audit mail --dry-run`."""
    # Exit 0: limpio
    code0 = cli_main([
        "run",
        "--input", str(FIXTURES_ROOT / "synthetic_clean" / "narrative_clean"),
        "--out", str(tmp_path / "cli_0"),
        "--fixed-timestamp", "2026-01-01T00:00:00Z",
    ])
    assert code0 == 0

    # Exit 3: manipulación
    code3 = cli_main([
        "run",
        "--input", str(FIXTURES_ROOT / "synthetic_faulty" / "manipulation_package"),
        "--out", str(tmp_path / "cli_3"),
        "--fixed-timestamp", "2026-01-01T00:00:00Z",
    ])
    assert code3 == 3

    # Exit 2: revisión metodológica requerida (falta ética en ECA)
    ms_rev = tmp_path / "rev.md"
    ms_rev.write_text(
        "# Randomized Controlled Trial\n\n"
        "Authors: Laura Díaz\nAffiliation: Clínica Norte\n\n"
        "## Methods\nDouble-blind trial. Power 80%.\n\n"
        "## Declarations\nFunding: None. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n1. Doe J (2020). Ref. doi: 10.1000/r1.\n",
        encoding="utf-8",
    )
    code2 = cli_main([
        "run",
        "--input", str(ms_rev),
        "--out", str(tmp_path / "cli_2"),
        "--fixed-timestamp", "2026-01-01T00:00:00Z",
    ])
    assert code2 == 2

    # Exit 1: combinación inválida (--verify-citations-fulltext sin --online) y ruta inexistente
    code1_flags = cli_main([
        "run",
        "--input", str(ms_rev),
        "--out", str(tmp_path / "cli_err"),
        "--verify-citations-fulltext",
    ])
    assert code1_flags == 1

    code1_missing = cli_main([
        "run",
        "--input", str(tmp_path / "does_not_exist.pdf"),
        "--out", str(tmp_path / "cli_err2"),
    ])
    assert code1_missing == 1

    # Subcomando `health-audit mail` en modo --dry-run
    manifest_file = next((tmp_path / "cli_2").rglob("audit_manifest.json"))
    mail_code = cli_main([
        "mail",
        "--manifest", str(manifest_file),
        "--out", str(tmp_path / "mail_out"),
        "--dry-run",
    ])
    assert mail_code == 0
    assert (tmp_path / "mail_out" / "email_draft.txt").exists()


def test_gold_standard_benchmark_skeleton_executes_cleanly() -> None:
    """Ejecuta el esqueleto del Benchmark Gold Standard verificando 0 % falsos CRITICO."""
    summary = evaluate_gold_standard()
    assert summary["negative_controls_total"] == 4
    assert summary["negative_false_critical_count"] == 0
    assert summary["false_critical_rate"] == 0.0
    assert summary["precision"] == 1.0
    assert summary["recall"] == 1.0
