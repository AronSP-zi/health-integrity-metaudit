"""Esqueleto ejecutable del Benchmark Gold Standard (Sección 6.2 de v1.6.0)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from health_audit.cli import run_audit

FIXTURES_ROOT = Path(__file__).resolve().parent.parent / "fixtures"

DEFAULT_CASES: list[dict[str, Any]] = [
    {
        "case_id": "clean_eca",
        "path": FIXTURES_ROOT / "synthetic_clean" / "eca_clean",
        "expected_positive": False,
        "expected_rules": [],
    },
    {
        "case_id": "clean_rs_contextual_zombie",
        "path": FIXTURES_ROOT / "synthetic_clean" / "rs_clean_contextual_zombie",
        "expected_positive": False,
        "expected_rules": [],
    },
    {
        "case_id": "clean_narrative",
        "path": FIXTURES_ROOT / "synthetic_clean" / "narrative_clean",
        "expected_positive": False,
        "expected_rules": [],
    },
    {
        "case_id": "clean_case_report_care",
        "path": FIXTURES_ROOT / "synthetic_clean" / "case_report_care_clean",
        "expected_positive": False,
        "expected_rules": [],
    },
    {
        "case_id": "faulty_manipulation_package",
        "path": FIXTURES_ROOT / "synthetic_faulty" / "manipulation_package",
        "expected_positive": True,
        "expected_rules": ["ING-06", "ING-10", "ING-11", "NUM-01", "NUM-05", "REF-02a", "TAB-01", "TAB-03", "TAB-05a", "TAB-05b"],
    },
]


def evaluate_gold_standard(cases: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Evalúa tasa de falsos CRITICO en controles negativos y precisión/recall en positivos."""
    eval_cases = cases if cases is not None else DEFAULT_CASES
    neg_total = 0
    neg_false_critical = 0
    tp = 0
    fp = 0
    fn = 0
    per_case: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="gold_benchmark_") as tmp:
        out_dir = Path(tmp)
        for case in eval_cases:
            manifest, _ = run_audit(
                input_path=Path(case["path"]),
                out_dir=out_dir,
                online=False,
                fixed_timestamp="2026-01-01T00:00:00Z",
                generate_email_draft=False,
            )
            stable_crit_rules = sorted(
                {
                    f["rule_id"]
                    for f in manifest.findings
                    if f["maturity"] == "STABLE" and f["severity"] == "CRITICO"
                }
            )
            all_triggered = sorted({f["rule_id"] for f in manifest.findings if f["severity"] in ("CRITICO", "ADVERTENCIA")})

            if not case["expected_positive"]:
                neg_total += 1
                if stable_crit_rules:
                    neg_false_critical += 1
                    fp += len(stable_crit_rules)
            else:
                expected_set = set(case["expected_rules"])
                triggered_set = set(all_triggered)
                tp += len(expected_set & triggered_set)
                fn += len(expected_set - triggered_set)

            per_case.append(
                {
                    "case_id": case["case_id"],
                    "triage": manifest.triage_level,
                    "stable_critical_rules": stable_crit_rules,
                }
            )

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    false_critical_rate = neg_false_critical / neg_total if neg_total > 0 else 0.0

    return {
        "negative_controls_total": neg_total,
        "negative_false_critical_count": neg_false_critical,
        "false_critical_rate": false_critical_rate,
        "positive_tp": tp,
        "positive_fp": fp,
        "positive_fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "cases": per_case,
    }


if __name__ == "__main__":
    import sys

    summary = evaluate_gold_standard()
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if summary["negative_false_critical_count"] > 0:
        print(
            f"[ERROR] Benchmark Gold Standard (suite sintética de CI) falló: "
            f"{summary['negative_false_critical_count']} control(es) negativo(s) dispararon CRITICO STABLE.",
            file=sys.stderr,
        )
        raise SystemExit(1)
