"""Familia 5 — Auditoría de tablas, microdatos y detección de simulación encubierta (TAB-01..05a/b/c)."""

from __future__ import annotations

import ast
import math
import re
from typing import Any

import numpy as np
from scipy import stats

from health_audit.checks.governance import is_rule_applicable
from health_audit.ingest.loader import LoadedPackage, TabularDataset, normalize_number_str
from health_audit.models import (
    Certainty,
    FamilyCode,
    Finding,
    Maturity,
    PatternClass,
    RuleNotVerified,
    Severity,
    make_finding,
)

_ID_COL_RE = re.compile(r"^(?:id|patient_?id|subj(?:ect)?_?id|record_?id|row|index|folio)$", re.IGNORECASE)

_SIMULATION_DECLARED_RE = re.compile(
    r"\b(?:monte\s+carlo|bootstrap(?:ping)?|synthetic\s+data|datos?\s+sint[eé]ticos?|"
    r"simulated\s+data|datos?\s+simulados?|simulation\s+study|estudio\s+de\s+simulaci[oó]n|"
    r"multiple\s+imputation|imputaci[oó]n\s+m[uú]ltiple|in\s+silico)\b",
    re.IGNORECASE,
)

_PYTHON_SYNTH_MODULES = {
    "random",
    "faker",
}
_PYTHON_SYNTH_ATTRS = {
    "normal", "uniform", "randint", "randn", "rand", "binomial", "poisson",
    "exponential", "choice", "gamma", "beta", "lognormal", "multivariate_normal",
    "rvs", "make_classification", "make_regression", "make_blobs",
    "gauss", "random", "randrange", "sample",
}
_R_SYNTH_CALL_RE = re.compile(
    r"\b(rnorm|runif|rbinom|rpois|rexp|rgamma|rbeta|rlnorm|mvrnorm)\s*\(",
    re.IGNORECASE,
)


def _extract_numeric_matrix(
    ds: TabularDataset,
    lang: str,
) -> tuple[list[str], list[list[float | None]]]:
    """Extrae columnas numéricas no-ID de un TabularDataset."""
    col_values: list[tuple[str, list[float | None]]] = []
    for c_idx, col in enumerate(ds.columns):
        if _ID_COL_RE.match(col.strip()):
            continue
        parsed_col: list[float | None] = []
        numeric_count = 0
        non_empty = 0
        for row in ds.raw_rows:
            cell = row[c_idx].strip() if c_idx < len(row) else ""
            if not cell:
                parsed_col.append(None)
                continue
            non_empty += 1
            v = normalize_number_str(cell, lang)
            parsed_col.append(v)
            if v is not None:
                numeric_count += 1
        if non_empty > 0 and (numeric_count / non_empty) >= 0.80:
            col_values.append((col, parsed_col))

    if not col_values:
        return [], []
    col_names = [c for c, _ in col_values]
    n_rows = len(ds.raw_rows)
    matrix: list[list[float | None]] = [
        [col_values[c][1][r] for c in range(len(col_values))]
        for r in range(n_rows)
    ]
    return col_names, matrix


def _is_derived_column(col_name: str, derived_patterns: list[str]) -> bool:
    low = col_name.strip().lower()
    tokens = set(re.split(r"[^a-z0-9]+", low))
    for pat in derived_patterns:
        p = pat.lower().strip()
        if not p:
            continue
        if p.endswith("_"):
            if low.startswith(p) or f"_{p}" in low:
                return True
        elif p in tokens or low == p:
            return True
    return False


def _detect_python_synthetic_ast(code: str) -> list[tuple[int, str]]:
    """Inspecciona un script Python mediante AST real en busca de generadores de datos sintéticos."""
    hits: list[tuple[int, str]] = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return hits

    # Rastrear aliases de módulos importados (ej. import numpy as np, from numpy import random as rng)
    np_aliases: set[str] = {"np", "numpy"}
    rng_aliases: set[str] = {"random", "rng"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                as_name = alias.asname or alias.name
                if alias.name == "numpy":
                    np_aliases.add(as_name)
                elif alias.name in ("numpy.random", "random", "faker"):
                    rng_aliases.add(as_name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                as_name = alias.asname or alias.name
                if mod in ("numpy", "scipy") and alias.name == "random":
                    rng_aliases.add(as_name)
                elif mod in ("numpy.random", "random", "sklearn.datasets", "faker"):
                    rng_aliases.add(as_name)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        call_name = ""
        if isinstance(func, ast.Attribute):
            attr = func.attr
            # np.random.normal(...) / rng.normal(...) / stats.norm.rvs(...) / Faker().name()
            parts: list[str] = [attr]
            cur = func.value
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            chain = ".".join(reversed(parts))
            if (
                attr in _PYTHON_SYNTH_ATTRS
                and (
                    any(p in rng_aliases for p in parts)
                    or "random" in parts
                    or "default_rng" in chain
                    or attr == "rvs"
                    or attr.startswith("make_")
                )
            ):
                call_name = chain
            elif any(p.lower() in _PYTHON_SYNTH_MODULES for p in parts):
                call_name = chain
        elif isinstance(func, ast.Name):
            if func.id in _PYTHON_SYNTH_ATTRS and func.id in rng_aliases:
                call_name = func.id

        if call_name:
            hits.append((getattr(node, "lineno", 1), call_name))

    return sorted(set(hits), key=lambda x: (x[0], x[1]))


def run_tabular_checks(
    *,
    pkg: LoadedPackage,
    anonymized_text: str,
    design: str,
    config: dict[str, Any],
) -> tuple[list[Finding], list[str], list[str], list[str], list[RuleNotVerified]]:
    """Ejecuta TAB-01..04 y TAB-05a/b/c sobre microdatos, tablas y scripts adjuntos."""
    findings: list[Finding] = []
    executed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    not_verified: list[RuleNotVerified] = []

    app_tab = is_rule_applicable(design, "TAB", config)
    if app_tab == "NA" and not pkg.tabular_datasets and not pkg.scripts:
        not_applicable.extend(["TAB-01", "TAB-02", "TAB-03", "TAB-04", "TAB-05a", "TAB-05b", "TAB-05c"])
        return findings, executed, passed, not_applicable, not_verified

    thresholds = config.get("thresholds", {})
    tab01_min_block = int(thresholds.get("tab_01", {}).get("block_manipulation_min_rows", 3))
    tab02_cfg = thresholds.get("tab_02", {})
    t2_min_rows = int(tab02_cfg.get("min_rows", 3))
    t2_min_cols = int(tab02_cfg.get("min_cols", 3))
    t2_min_r = float(tab02_cfg.get("min_correlation", 0.999))
    t2_max_shift = float(tab02_cfg.get("max_shift_range_fraction", 0.05))

    sentinels = {float(x) for x in thresholds.get("tab_04", {}).get("sentinel_values", [999, -99, 888, -999, 9999])}
    tab05_cfg = thresholds.get("tab_05", {})
    min_dec_05b = int(tab05_cfg.get("min_float_decimals", 6))
    min_frac_05b = float(tab05_cfg.get("min_fraction_high_precision", 0.80))
    derived_patterns = list(tab05_cfg.get("derived_column_patterns", []))
    min_n_gof = int(tab05_cfg.get("min_n_gof", 50))
    gof_p_hi = float(tab05_cfg.get("gof_single_col_p_high", 0.995))
    gof_p_comb_cut = float(tab05_cfg.get("gof_combined_p_cutoff", 0.001))
    gof_min_cols = int(tab05_cfg.get("gof_min_extreme_cols", 2))

    simulation_declared = bool(_SIMULATION_DECLARED_RE.search(anonymized_text))

    # Detectar CSV formula injection (SEC-04) si existe en algún dataset
    for ds in pkg.tabular_datasets:
        if ds.formula_injection_cells:
            first_row, first_col, first_val = ds.formula_injection_cells[0]
            findings.append(
                make_finding(
                    rule_id="SEC-04",
                    family=FamilyCode.SEC.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=f"{ds.name} (fila {first_row}, col: {first_col})",
                    evidence=(
                        f"CSV formula injection neutralizada ({len(ds.formula_injection_cells)} celda(s)); "
                        f"ejemplo prefijo peligroso en '{first_col}': '{first_val[:40]}'."
                    ),
                    normalized_target=f"{ds.name}:csv_formula_injection",
                    evidence_fingerprint=f"csv_inj:{len(ds.formula_injection_cells)}",
                )
            )

    if not pkg.tabular_datasets:
        for rid in ("TAB-01", "TAB-02", "TAB-03", "TAB-04", "TAB-05b", "TAB-05c"):
            not_verified.append(
                RuleNotVerified(rid, "SIN_MICRODATOS_ADJUNTOS", "No se proporcionaron archivos CSV/TSV suplementarios para auditoría tabular.")
            )
    else:
        executed.extend(["TAB-01", "TAB-02", "TAB-03", "TAB-04", "TAB-05b", "TAB-05c"])
        tab01_hit = False
        tab02_hit = False
        tab03_hit = False
        tab04_hit = False
        tab05b_hit = False
        tab05c_hit = False

        for ds in pkg.tabular_datasets:
            col_names, num_matrix = _extract_numeric_matrix(ds, pkg.language)

            # --- TAB-01: Filas o bloques exactamente duplicados ---
            row_sigs: dict[tuple[str, ...], list[int]] = {}
            non_id_indices = [
                i for i, col in enumerate(ds.columns) if not _ID_COL_RE.match(col.strip())
            ]
            for r_idx, row in enumerate(ds.raw_rows, start=2):
                sig = tuple(
                    row[i].strip() if i < len(row) else "" for i in non_id_indices
                )
                if any(sig):
                    row_sigs.setdefault(sig, []).append(r_idx)

            dup_groups = [rows for rows in row_sigs.values() if len(rows) >= 2]
            extra_dup_rows = sum(len(rows) - 1 for rows in dup_groups)

            # Detectar bloques contiguos duplicados de longitud >= tab01_min_block
            sig_list = [
                tuple(row[i].strip() if i < len(row) else "" for i in non_id_indices)
                for row in ds.raw_rows
            ]
            has_contiguous_block = False
            n_r = len(sig_list)
            for i in range(n_r - tab01_min_block + 1):
                blk_a = sig_list[i : i + tab01_min_block]
                if not any(any(r) for r in blk_a):
                    continue
                for j in range(i + tab01_min_block, n_r - tab01_min_block + 1):
                    if blk_a == sig_list[j : j + tab01_min_block]:
                        has_contiguous_block = True
                        break
                if has_contiguous_block:
                    break

            if extra_dup_rows > 0:
                tab01_hit = True
                is_block_manip = has_contiguous_block or extra_dup_rows >= tab01_min_block
                sample_rows = sorted(dup_groups, key=lambda g: g[0])[0]
                findings.append(
                    make_finding(
                        rule_id="TAB-01",
                        family=FamilyCode.TAB.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=(
                            PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value
                            if is_block_manip
                            else PatternClass.PROBABLE_ERROR_HONESTO.value
                        ),
                        location=f"{ds.name} (filas {sample_rows[:6]})",
                        evidence=(
                            f"Duplicación exacta detectada en microdatos: {extra_dup_rows} fila(s) duplicada(s) "
                            f"(bloque contiguo >= {tab01_min_block}: {'SÍ' if has_contiguous_block else 'NO'})."
                        ),
                        normalized_target=f"tab01:{ds.name}",
                        evidence_fingerprint=f"dups={extra_dup_rows}:block={has_contiguous_block}",
                    )
                )

            # --- TAB-02: Duplicación difusa (bloques >=3x>=3 con r>=0.999 o desplazamiento ±ε) ---
            if len(col_names) >= t2_min_cols and len(num_matrix) >= 2 * t2_min_rows:
                complete_rows: list[tuple[int, np.ndarray]] = []
                for idx_r, r_vals in enumerate(num_matrix, start=2):
                    if all(v is not None for v in r_vals):
                        complete_rows.append((idx_r, np.array(r_vals, dtype=float)))

                if len(complete_rows) >= 2 * t2_min_rows:
                    arr_all = np.vstack([r[1] for r in complete_rows])
                    col_ranges = np.ptp(arr_all, axis=0)
                    col_ranges_safe = np.where(col_ranges > 0, col_ranges, 1.0)
                    found_fuzzy: tuple[int, int, float, float] | None = None

                    n_comp = len(complete_rows)
                    for i in range(n_comp - t2_min_rows + 1):
                        blk_a = arr_all[i : i + t2_min_rows]
                        for j in range(i + t2_min_rows, n_comp - t2_min_rows + 1):
                            blk_b = arr_all[j : j + t2_min_rows]
                            if np.allclose(blk_a, blk_b, atol=1e-12):
                                continue  # Exact duplicate handled by TAB-01
                            diff_mat = blk_b - blk_a
                            med_shift = np.median(diff_mat, axis=0)
                            # Desplazamiento constante o ruido mínimo en cada columna
                            resid = np.abs(diff_mat - med_shift)
                            max_rel_resid = float(np.max(resid / col_ranges_safe))
                            max_rel_shift = float(np.max(np.abs(med_shift) / col_ranges_safe))
                            # Correlación de Pearson entre bloques centrados
                            flat_a = blk_a.ravel()
                            flat_b = blk_b.ravel()
                            if np.std(flat_a) > 1e-12 and np.std(flat_b) > 1e-12:
                                r_val = float(np.corrcoef(flat_a, flat_b)[0, 1])
                            else:
                                r_val = 0.0
                            if (r_val >= t2_min_r and max_rel_resid <= t2_max_shift) or (
                                max_rel_resid <= 0.01 and 0.0 < max_rel_shift <= t2_max_shift
                            ):
                                found_fuzzy = (
                                    complete_rows[i][0],
                                    complete_rows[j][0],
                                    r_val,
                                    max_rel_shift,
                                )
                                break
                        if found_fuzzy is not None:
                            break

                    if found_fuzzy is not None:
                        tab02_hit = True
                        r_a, r_b, r_val, rel_sh = found_fuzzy
                        findings.append(
                            make_finding(
                                rule_id="TAB-02",
                                family=FamilyCode.TAB.value,
                                layer="Capa 1",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.CRITICO.value,
                                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                location=f"{ds.name} (bloques filas {r_a}–{r_a + t2_min_rows - 1} vs. {r_b}–{r_b + t2_min_rows - 1})",
                                evidence=(
                                    f"Duplicación difusa detectada entre bloques de {t2_min_rows}×{len(col_names)} celdas: "
                                    f"correlación r={r_val:.6f}, desplazamiento relativo={rel_sh * 100:.2f} % del rango."
                                ),
                                normalized_target=f"tab02:{ds.name}:{r_a}:{r_b}",
                                evidence_fingerprint=f"fuzzy:{r_val:.5f}:{rel_sh:.4f}",
                            )
                        )

            # --- TAB-03: Contraste microdatos vs. tablas/texto del manuscrito ---
            tab03_findings = _check_tab03_microdata_vs_manuscript(ds, col_names, num_matrix, pkg, anonymized_text)
            if tab03_findings:
                tab03_hit = True
                findings.extend(tab03_findings)

            # --- TAB-04: Valores centinela (999, -99, 888) y varianza cero ---
            for c_idx, col in enumerate(col_names):
                vals = [r[c_idx] for r in num_matrix if r[c_idx] is not None]
                if len(vals) < 5:
                    continue
                found_sentinels = sorted({v for v in vals if v in sentinels})
                non_sentinels = [v for v in vals if v not in sentinels]
                if found_sentinels and non_sentinels:
                    # Solo alertar si el valor centinela es un salto anómalo respecto al rango real
                    ns_min, ns_max = min(non_sentinels), max(non_sentinels)
                    anomalous = [s for s in found_sentinels if s > ns_max * 2.0 + 50 or s < ns_min - 50]
                    if anomalous:
                        tab04_hit = True
                        findings.append(
                            make_finding(
                                rule_id="TAB-04",
                                family=FamilyCode.TAB.value,
                                layer="Capa 1",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.ADVERTENCIA.value,
                                pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                                location=f"{ds.name} (col: {col})",
                                evidence=(
                                    f"Posible valor centinela sin limpiar ({anomalous}) mezclado con datos clínicos "
                                    f"(rango sin centinelas: [{ns_min:.2f}, {ns_max:.2f}])."
                                ),
                                normalized_target=f"tab04:{ds.name}:{col}:sentinel",
                                evidence_fingerprint=f"sentinel:{col}:{anomalous}",
                            )
                        )
                if float(np.std(vals, ddof=1)) == 0.0:
                    tab04_hit = True
                    findings.append(
                        make_finding(
                            rule_id="TAB-04",
                            family=FamilyCode.TAB.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.ADVERTENCIA.value,
                            pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                            location=f"{ds.name} (col: {col})",
                            evidence=f"Columna numérica '{col}' presenta varianza cero (todos los {len(vals)} valores son idénticos: {vals[0]}).",
                            normalized_target=f"tab04:{ds.name}:{col}:zero_var",
                            evidence_fingerprint=f"zero_var:{col}:{vals[0]}",
                        )
                    )

            # --- TAB-05b: Precisión flotante artificial en columnas clínicas crudas ---
            if not simulation_declared:
                for col_pos, col in enumerate(ds.columns):
                    if _ID_COL_RE.match(col.strip()) or _is_derived_column(col, derived_patterns):
                        continue
                    raw_cells = [row[col_pos].strip() for row in ds.raw_rows if col_pos < len(row) and row[col_pos].strip()]
                    if len(raw_cells) < 10:
                        continue
                    numeric_raw: list[str] = []
                    high_prec_count = 0
                    for rc in raw_cells:
                        val = normalize_number_str(rc, pkg.language)
                        if val is None:
                            continue
                        numeric_raw.append(rc)
                        norm_rc = rc.replace(",", ".")
                        if "." in norm_rc:
                            frac_part = norm_rc.split(".")[1].rstrip("0")
                            if len(frac_part) >= min_dec_05b:
                                high_prec_count += 1
                    if len(numeric_raw) >= 10 and (high_prec_count / len(numeric_raw)) > min_frac_05b:
                        tab05b_hit = True
                        example = next(
                            (rc for rc in numeric_raw if "." in rc.replace(",", ".") and len(rc.replace(",", ".").split(".")[1].rstrip("0")) >= min_dec_05b),
                            numeric_raw[0],
                        )
                        findings.append(
                            make_finding(
                                rule_id="TAB-05b",
                                family=FamilyCode.TAB.value,
                                layer="Capa 1",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.CRITICO.value,
                                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                location=f"{ds.name} (col: {col})",
                                evidence=(
                                    f"Precisión flotante artificial en variable clínica cruda '{col}': "
                                    f"{high_prec_count}/{len(numeric_raw)} ({100 * high_prec_count / len(numeric_raw):.1f} %) "
                                    f"celdas tienen >= {min_dec_05b} decimales no nulos (ej. '{example}') sin declaración de simulación."
                                ),
                                normalized_target=f"tab05b:{ds.name}:{col}",
                                evidence_fingerprint=f"high_prec:{col}:{high_prec_count}/{len(numeric_raw)}",
                            )
                        )

            # --- TAB-05c: Bondad de ajuste multi-columna tipo grilla cuantílica (EXPERIMENTAL) ---
            if not simulation_declared:
                gof_pvals: list[tuple[str, float]] = []
                for c_idx, col in enumerate(col_names):
                    if _is_derived_column(col, derived_patterns):
                        continue
                    col_raw = [r[c_idx] for r in num_matrix]
                    if any(v is None for v in col_raw):
                        continue
                    arr = np.array(col_raw, dtype=float)
                    if len(arr) < min_n_gof or float(np.std(arr)) == 0.0:
                        continue
                    # Verificar ausencia de atípicos Tukey IQR
                    q1, q3 = float(np.percentile(arr, 25)), float(np.percentile(arr, 75))
                    iqr = q3 - q1
                    if iqr > 0 and np.any((arr < q1 - 1.5 * iqr) | (arr > q3 + 1.5 * iqr)):
                        continue
                    # Shapiro-Wilk soporta hasta 5000 muestras
                    sample_arr = arr[:5000]
                    _, p_sw = stats.shapiro(sample_arr)
                    gof_pvals.append((col, float(p_sw)))

                extreme_cols = [(c, p) for c, p in gof_pvals if p > gof_p_hi]
                if len(extreme_cols) >= gof_min_cols:
                    # Prueba combinada de Fisher sobre la cola superior u_i = 1 - p_i
                    u_vals = [max(1e-15, 1.0 - p) for _, p in gof_pvals]
                    fisher_stat = -2.0 * sum(math.log(u) for u in u_vals)
                    p_comb = float(stats.chi2.sf(fisher_stat, 2 * len(u_vals)))
                    if p_comb < gof_p_comb_cut:
                        tab05c_hit = True
                        cols_str = ", ".join(f"{c} (p={p:.5f})" for c, p in extreme_cols[:4])
                        findings.append(
                            make_finding(
                                rule_id="TAB-05c",
                                family=FamilyCode.TAB.value,
                                layer="Capa 1",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.EXPERIMENTAL.value,
                                severity=Severity.ADVERTENCIA.value,
                                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                                location=f"{ds.name}",
                                evidence=(
                                    f"Exceso multi-columna de normalidad artificial tipo grilla cuantílica sin atípicos/perdidos: "
                                    f"{cols_str}; prueba combinada Fisher p={p_comb:.6f} (< {gof_p_comb_cut})."
                                ),
                                normalized_target=f"tab05c:{ds.name}",
                                evidence_fingerprint=f"gof:{len(extreme_cols)}:{p_comb:.5f}",
                                human_review_required=True,
                            )
                        )

        if not tab01_hit:
            passed.append("TAB-01")
        if not tab02_hit:
            passed.append("TAB-02")
        if not tab03_hit:
            passed.append("TAB-03")
        if not tab04_hit:
            passed.append("TAB-04")
        if not tab05b_hit:
            passed.append("TAB-05b")
        if not tab05c_hit:
            passed.append("TAB-05c")

    # --- TAB-05a: Detección AST en scripts adjuntos de generadores sintéticos no declarados ---
    if not pkg.scripts:
        not_verified.append(
            RuleNotVerified("TAB-05a", "SIN_SCRIPTS_ADJUNTOS", "No se adjuntaron scripts .py/.R para inspección AST de generadores sintéticos.")
        )
    else:
        executed.append("TAB-05a")
        tab05a_hit = False
        if not simulation_declared:
            for script in pkg.scripts:
                if script.language == "python":
                    ast_hits = _detect_python_synthetic_ast(script.content)
                    for lineno, call_name in ast_hits:
                        tab05a_hit = True
                        findings.append(
                            make_finding(
                                rule_id="TAB-05a",
                                family=FamilyCode.TAB.value,
                                layer="Capa 1-2",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.STABLE.value,
                                severity=Severity.CRITICO.value,
                                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                location=f"{script.name} (línea {lineno})",
                                evidence=(
                                    f"Detección AST en script adjunto: llamada a generador sintético `{call_name}` "
                                    "sin declaración de simulación, bootstrap ni imputación en el manuscrito."
                                ),
                                normalized_target=f"tab05a:{script.name}:{call_name}",
                                evidence_fingerprint=f"ast:{script.name}:{call_name}",
                            )
                        )
                elif script.language == "r":
                    for line_idx, line in enumerate(script.content.splitlines(), start=1):
                        for m_r in _R_SYNTH_CALL_RE.finditer(line):
                            tab05a_hit = True
                            call_r = m_r.group(1)
                            findings.append(
                                make_finding(
                                    rule_id="TAB-05a",
                                    family=FamilyCode.TAB.value,
                                    layer="Capa 1-2",
                                    certainty=Certainty.DET.value,
                                    maturity=Maturity.STABLE.value,
                                    severity=Severity.CRITICO.value,
                                    pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                    location=f"{script.name} (línea {line_idx})",
                                    evidence=(
                                        f"Generador sintético R `{call_r}()` detectado en script adjunto "
                                        "sin declaración de simulación ni bootstrap en el manuscrito."
                                    ),
                                    normalized_target=f"tab05a:{script.name}:{call_r}",
                                    evidence_fingerprint=f"r_synth:{script.name}:{call_r}",
                                )
                            )
        if not tab05a_hit:
            passed.append("TAB-05a")

    return findings, executed, passed, not_applicable, not_verified


def _check_tab03_microdata_vs_manuscript(
    ds: TabularDataset,
    col_names: list[str],
    num_matrix: list[list[float | None]],
    pkg: LoadedPackage,
    anonymized_text: str,
) -> list[Finding]:
    """TAB-03: Contrasta N, medias y DE reportadas en tablas/texto del manuscrito contra los microdatos."""
    out: list[Finding] = []
    if not col_names or not num_matrix:
        return out

    # Precomputar estadísticas exactas por columna (en minúsculas y sin guiones bajos)
    col_stats: dict[str, tuple[str, int, float, float, float]] = {}
    for c_idx, col in enumerate(col_names):
        vals = [r[c_idx] for r in num_matrix if r[c_idx] is not None]
        if len(vals) < 2:
            continue
        arr = np.array(vals, dtype=float)
        key = re.sub(r"[^a-z0-9]", "", col.lower())
        col_stats[key] = (
            col,
            len(vals),
            float(np.mean(arr)),
            float(np.std(arr, ddof=1)),
            float(np.median(arr)),
        )

    # 1. Revisar tablas del manuscrito (ej. | Variable | N | Mean (SD) |)
    mean_sd_re = re.compile(r"([+-]?\d+(?:[.,]\d+)?)\s*(?:±|\+/-|\()\s*(\d+(?:[.,]\d+)?)\)?")
    for tbl in pkg.manuscript_tables:
        for row in tbl.rows:
            if not row:
                continue
            var_key = re.sub(r"[^a-z0-9]", "", row[0].lower())
            if var_key not in col_stats:
                continue
            orig_col, n_real, mean_real, sd_real, _med_real = col_stats[var_key]
            for cell in row[1:]:
                m = mean_sd_re.search(cell)
                if not m:
                    continue
                m_rep_s = m.group(1).replace(",", ".")
                sd_rep_s = m.group(2).replace(",", ".")
                m_rep, sd_rep = float(m_rep_s), float(sd_rep_s)
                m_dec = len(m_rep_s.split(".")[1]) if "." in m_rep_s else 0
                sd_dec = len(sd_rep_s.split(".")[1]) if "." in sd_rep_s else 0
                m_tol = 0.5 * (10 ** (-m_dec)) + 0.05
                sd_tol = 0.5 * (10 ** (-sd_dec)) + 0.05

                if abs(m_rep - mean_real) > m_tol or abs(sd_rep - sd_real) > sd_tol:
                    out.append(
                        make_finding(
                            rule_id="TAB-03",
                            family=FamilyCode.TAB.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"{ds.name} vs. {pkg.manuscript_name} ({orig_col})",
                            evidence=(
                                f"Discrepancia microdatos vs. tabla del manuscrito para '{orig_col}' (N={n_real}): "
                                f"reportado media={m_rep_s} ± DE={sd_rep_s} vs. recalculado media={mean_real:.2f} ± DE={sd_real:.2f}."
                            ),
                            normalized_target=f"tab03:{ds.name}:{orig_col}",
                            evidence_fingerprint=f"rep={m_rep_s}/{sd_rep_s}|calc={mean_real:.2f}/{sd_real:.2f}",
                        )
                    )
                break

    # 2. También revisar menciones explícitas en texto: "<col_name>: mean = X, SD = Y"
    for key, (orig_col, n_real, mean_real, sd_real, _med) in col_stats.items():
        if len(orig_col) < 3:
            continue
        pat = re.compile(
            rf"\b{re.escape(orig_col)}\b[^\n.;]{{0,30}}?(?:mean|media)\s*=\s*([+-]?\d+(?:[.,]\d+)?)"
            rf"(?:[^\n.;]{{0,20}}?(?:SD|DE)\s*=\s*(\d+(?:[.,]\d+)?))?",
            re.IGNORECASE,
        )
        m = pat.search(anonymized_text)
        if m:
            m_rep_s = m.group(1).replace(",", ".")
            m_rep = float(m_rep_s)
            m_dec = len(m_rep_s.split(".")[1]) if "." in m_rep_s else 0
            m_tol = 0.5 * (10 ** (-m_dec)) + 0.05
            sd_mismatch = False
            sd_rep_s = m.group(2).replace(",", ".") if m.group(2) else None
            if sd_rep_s is not None:
                sd_dec = len(sd_rep_s.split(".")[1]) if "." in sd_rep_s else 0
                sd_tol = 0.5 * (10 ** (-sd_dec)) + 0.05
                sd_mismatch = abs(float(sd_rep_s) - sd_real) > sd_tol
            if abs(m_rep - mean_real) > m_tol or sd_mismatch:
                out.append(
                    make_finding(
                        rule_id="TAB-03",
                        family=FamilyCode.TAB.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=f"{ds.name} vs. {pkg.manuscript_name} ({orig_col})",
                        evidence=(
                            f"Discrepancia microdatos vs. texto para '{orig_col}' (N={n_real}): "
                            f"reportado media={m_rep_s}"
                            f"{f', DE={sd_rep_s}' if sd_rep_s else ''} "
                            f"vs. recalculado media={mean_real:.2f}, DE={sd_real:.2f}."
                        ),
                        normalized_target=f"tab03_text:{ds.name}:{orig_col}",
                        evidence_fingerprint=f"rep={m_rep_s}|calc={mean_real:.2f}",
                    )
                )

    return out
