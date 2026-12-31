"""Pruebas de determinismo estricto (META-01, META-02, META-04, META-05)."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from health_audit.cli import run_audit
from health_audit.models import compute_finding_id

SRC_ROOT = Path(__file__).resolve().parent.parent / "src" / "health_audit"
FIXTURES_ROOT = Path(__file__).resolve().parent / "fixtures"


def test_ast_forbids_random_uuid_hash_and_unsorted_listdir() -> None:
    """Verifica mediante AST que ningún módulo de src/health_audit use random, uuid4, np.random, hash() o os.listdir."""
    forbidden_imports = {"random", "secrets"}
    violations: list[str] = []

    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in forbidden_imports or alias.name.startswith("numpy.random"):
                        violations.append(f"{py_file.name}:{node.lineno} import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod in forbidden_imports or mod.startswith("numpy.random"):
                    violations.append(f"{py_file.name}:{node.lineno} from {mod}")
                for alias in node.names:
                    if alias.name == "uuid4":
                        violations.append(f"{py_file.name}:{node.lineno} import uuid4")
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in ("hash", "uuid4"):
                    violations.append(f"{py_file.name}:{node.lineno} call {node.func.id}()")
                elif isinstance(node.func, ast.Attribute):
                    if node.func.attr in ("uuid4", "listdir"):
                        violations.append(f"{py_file.name}:{node.lineno} attr .{node.func.attr}()")
                    if node.func.attr == "random" and isinstance(node.func.value, ast.Name) and node.func.value.id in ("np", "numpy"):
                        violations.append(f"{py_file.name}:{node.lineno} np.random")

    assert violations == [], f"Violaciones de determinismo detectadas: {violations}"


def test_two_runs_are_byte_for_byte_identical(tmp_path: Path) -> None:
    """Dos corridas independientes con --fixed-timestamp producen JSON, HTML y TXT idénticos byte a byte."""
    fixture = FIXTURES_ROOT / "synthetic_faulty" / "manipulation_package"
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"

    manifest_a, dir_a = run_audit(
        input_path=fixture,
        out_dir=out_a,
        online=False,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )
    manifest_b, dir_b = run_audit(
        input_path=fixture,
        out_dir=out_b,
        online=False,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )

    assert manifest_a.run_id == manifest_b.run_id
    assert manifest_a.meta_04_inputs_unchanged is True

    for fname in ("audit_manifest.json", "reporte_autor.html", "email_draft.txt"):
        bytes_a = (dir_a / fname).read_bytes()
        bytes_b = (dir_b / fname).read_bytes()
        assert bytes_a == bytes_b, f"Diferencia detectada en {fname} entre corridas determinísticas"


def test_run_id_changes_when_config_changes(tmp_path: Path) -> None:
    """Cambiar umbrales en --config debe alterar config_sha256 y run_id."""
    fixture = FIXTURES_ROOT / "synthetic_clean" / "eca_clean"
    custom_cfg = tmp_path / "custom.yaml"
    default_cfg_text = (SRC_ROOT / "config" / "default_thresholds.yaml").read_text(encoding="utf-8")
    custom_cfg.write_text(default_cfg_text.replace("min_float_decimals: 6", "min_float_decimals: 7"), encoding="utf-8")

    m1, _ = run_audit(input_path=fixture, out_dir=tmp_path / "o1", fixed_timestamp="2026-01-01T00:00:00Z")
    m2, _ = run_audit(
        input_path=fixture,
        out_dir=tmp_path / "o2",
        config_path=custom_cfg,
        fixed_timestamp="2026-01-01T00:00:00Z",
    )

    assert m1.config_sha256 != m2.config_sha256
    assert m1.run_id != m2.run_id


def test_finding_id_canonical_stability_and_meta05_resubmission_diff(tmp_path: Path) -> None:
    """finding_id es estable ante cambios de paginación y META-05 clasifica resolved/persisting/new."""
    fid1 = compute_finding_id("NUM-01", "grim:N=20:mean=3.17", "Grim_Fail: 3.17000")
    fid2 = compute_finding_id("num-01", "  GRIM:n=20:mean=3.17 ", "grim_fail:   3.17")
    assert fid1 == fid2

    v1 = tmp_path / "v1.md"
    v2 = tmp_path / "v2.md"

    v1.write_text(
        "# Randomized Controlled Trial\n\n"
        "Authors: Ana Torres\n"
        "Affiliation: Hospital Central\n\n"
        "## Methods\n"
        "Double-blind allocation concealment. Power calculation 80%.\n\n"
        "## Results\n"
        "Likert score (n = 20): mean = 3.17. Effect size d = 0.50, p = 0.02.\n\n"
        "## Declarations\n"
        "Funding: Grant. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n"
        "1. Smith J (2020). Valid paper. J Med. doi: 10.1000/test1.\n",
        encoding="utf-8",
    )

    # En v2 añadimos salto de página (\f), resolvemos ética (ING-03), mantenemos GRIM (NUM-01) y añadimos error de CI (NUM-05)
    v2.write_text(
        "# Randomized Controlled Trial\n\n"
        "Authors: Ana Torres\n"
        "Affiliation: Hospital Central\n\n"
        "\f\n"
        "## Methods\n"
        "Ethics committee approved protocol 2024-01 and informed consent was obtained. "
        "Double-blind allocation concealment. Power calculation 80%.\n\n"
        "\f\n"
        "## Results\n"
        "Likert score (n = 20): mean = 3.17. Effect size OR = 4.00 (95% CI: 1.10-5.00), p = 0.02.\n\n"
        "## Declarations\n"
        "Funding: Grant. Conflict of interest: None. Generative AI: None.\n\n"
        "## References\n"
        "1. Smith J (2020). Valid paper. J Med. doi: 10.1000/test1.\n",
        encoding="utf-8",
    )

    _, dir_v1 = run_audit(input_path=v1, out_dir=tmp_path / "out_v1", fixed_timestamp="2026-01-01T00:00:00Z")
    _, dir_v2 = run_audit(
        input_path=v2,
        out_dir=tmp_path / "out_v2",
        previous_manifest_path=dir_v1 / "audit_manifest.json",
        fixed_timestamp="2026-01-01T00:00:00Z",
    )

    diff = json.loads((dir_v2 / "resubmission_diff.json").read_text(encoding="utf-8"))
    resolved_rules = {f["rule_id"] for f in diff["resolved"]}
    persisting_rules = {f["rule_id"] for f in diff["persisting"]}
    new_rules = {f["rule_id"] for f in diff["new"]}

    assert "ING-03" in resolved_rules
    assert "NUM-01" in persisting_rules
    assert "NUM-05" in new_rules
