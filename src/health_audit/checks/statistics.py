"""Familia 4 — Forense estadística, psicométrica y de síntesis (NUM-01..08, PSI-01, SYN-01..02)."""

from __future__ import annotations

import math
import re
from decimal import Decimal, ROUND_HALF_EVEN, ROUND_HALF_UP
from typing import Any

import numpy as np
from scipy import stats

from health_audit.checks.governance import is_rule_applicable
from health_audit.ingest.loader import LoadedPackage, normalize_number_str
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


# ---------------------------------------------------------------------------
# NUM-01 (GRIM) y NUM-02 (GRIMMER) — Implementación exacta con aritmética Decimal
# ---------------------------------------------------------------------------

def _round_decimal_modes(val: Decimal, decimals: int) -> set[str]:
    quant = Decimal("1") if decimals == 0 else Decimal("1." + "0" * decimals)
    r_up = val.quantize(quant, rounding=ROUND_HALF_UP)
    r_even = val.quantize(quant, rounding=ROUND_HALF_EVEN)
    return {f"{r_up:.{decimals}f}", f"{r_even:.{decimals}f}"}


def grim_possible_sums(mean_str: str, n: int) -> tuple[bool, list[int]]:
    """Test GRIM exacto (Brown & Heathers 2017) con redondeo half-up y half-to-even.

    Retorna (es_consistente, lista_de_sumas_enteras_compatibles).
    """
    if n <= 0:
        return True, []
    norm = mean_str.strip().replace(",", ".")
    if "." not in norm:
        return True, [int(Decimal(norm) * n)]
    decimals = len(norm.split(".")[1])
    if decimals == 2 and n > 100:
        return True, []
    if decimals == 1 and n > 10:
        return True, []
    if decimals > 2:
        return True, []

    mean_dec = Decimal(norm)
    target_fmt = f"{mean_dec:.{decimals}f}"
    half_ulp = Decimal("0.5") * (Decimal("10") ** (-decimals))

    lo_sum = math.floor(float((mean_dec - half_ulp) * n)) - 1
    hi_sum = math.ceil(float((mean_dec + half_ulp) * n)) + 1

    valid_sums: list[int] = []
    for k in range(lo_sum, hi_sum + 1):
        cand_mean = Decimal(k) / Decimal(n)
        if target_fmt in _round_decimal_modes(cand_mean, decimals):
            valid_sums.append(k)
    return len(valid_sums) > 0, valid_sums


def grim_test(mean_str: str, n: int) -> bool:
    """Devuelve True si la media reportada es aritméticamente posible para escala entera con N."""
    ok, _ = grim_possible_sums(mean_str, n)
    return ok


def grimmer_test(mean_str: str, sd_str: str, n: int) -> bool:
    """Test GRIMMER (Anaya 2016 / Allard 2018): consistencia de DE dado N y media entera (aproximación en punto flotante float/math.sqrt)."""
    if n < 2 or n > 100:
        return True
    norm_sd = sd_str.strip().replace(",", ".")
    if "." not in norm_sd:
        return True
    d_sd = len(norm_sd.split(".")[1])
    if d_sd < 2:
        return True

    grim_ok, valid_sums = grim_possible_sums(mean_str, n)
    if not grim_ok or not valid_sums:
        return False

    sd_dec = Decimal(norm_sd)
    target_sd_fmt = f"{sd_dec:.{d_sd}f}"
    half_ulp = Decimal("0.5") * (Decimal("10") ** (-d_sd))
    sd_lo = max(0.0, float(sd_dec - half_ulp))
    sd_hi = float(sd_dec + half_ulp)

    for s_sum in valid_sums:
        # Mínima suma de cuadrados alcanzable por N enteros que suman s_sum
        q, r = divmod(s_sum, n)
        min_ss_int = r * ((q + 1) ** 2) + (n - r) * (q ** 2)

        ss_lo = max(min_ss_int, math.floor((n - 1) * (sd_lo ** 2) + (s_sum ** 2) / n) - 1)
        ss_hi = math.ceil((n - 1) * (sd_hi ** 2) + (s_sum ** 2) / n) + 1

        for ss in range(ss_lo, ss_hi + 1):
            # Propiedad exacta de paridad: sum(x_i^2) ≡ sum(x_i) (mod 2)
            if (ss - s_sum) % 2 != 0:
                continue
            if ss < min_ss_int:
                continue
            numerator = ss - (s_sum ** 2) / n
            if numerator < -1e-12:
                continue
            var = max(0.0, numerator / (n - 1))
            cand_sd = Decimal(str(math.sqrt(var)))
            if target_sd_fmt in _round_decimal_modes(cand_sd, d_sd):
                return True

    return False


# ---------------------------------------------------------------------------
# NUM-03 (statcheck) — Recálculo exacto con scipy.stats
# ---------------------------------------------------------------------------

def recalculate_p_value(
    stat_type: str,
    stat_val: float,
    df1: float | None = None,
    df2: float | None = None,
    one_tailed: bool = False,
) -> float | None:
    """Recalcula el valor p exacto para t, F, chi2, r o z."""
    st = stat_type.lower()
    if st == "t":
        if df1 is None or df1 <= 0:
            return None
        p = float(stats.t.sf(abs(stat_val), df1))
        return p if one_tailed else min(1.0, 2.0 * p)
    if st == "f":
        if df1 is None or df2 is None or df1 <= 0 or df2 <= 0 or stat_val < 0:
            return None
        return float(stats.f.sf(stat_val, df1, df2))
    if st == "chi2":
        if df1 is None or df1 <= 0 or stat_val < 0:
            return None
        return float(stats.chi2.sf(stat_val, df1))
    if st == "r":
        if df1 is None or df1 <= 0 or abs(stat_val) >= 1.0:
            if abs(stat_val) == 1.0 and df1 and df1 > 0:
                return 0.0
            return None
        t_equiv = abs(stat_val) * math.sqrt(df1 / max(1e-15, 1.0 - stat_val ** 2))
        p = float(stats.t.sf(t_equiv, df1))
        return p if one_tailed else min(1.0, 2.0 * p)
    if st == "z":
        p = float(stats.norm.sf(abs(stat_val)))
        return p if one_tailed else min(1.0, 2.0 * p)
    return None


def _stat_p_interval(
    stat_type: str,
    stat_raw: str,
    df1: float | None,
    df2: float | None,
    one_tailed: bool,
) -> tuple[float, float, float] | None:
    """Calcula (p_exact, p_min, p_max) propagando el redondeo del estadístico reportado."""
    norm = stat_raw.strip().replace(",", ".")
    val = float(norm)
    dec = len(norm.split(".")[1]) if "." in norm else 0
    eps = 0.5 * (10 ** (-dec))

    p_exact = recalculate_p_value(stat_type, val, df1, df2, one_tailed)
    if p_exact is None:
        return None
    if stat_type == "r":
        v_lo = max(-0.999999, val - eps)
        v_hi = min(0.999999, val + eps)
    elif stat_type in ("f", "chi2"):
        v_lo = max(0.0, val - eps)
        v_hi = val + eps
    else:
        v_lo = val - eps
        v_hi = val + eps

    cands = [p_exact]
    for v in (v_lo, v_hi):
        pv = recalculate_p_value(stat_type, v, df1, df2, one_tailed)
        if pv is not None:
            cands.append(pv)
    return p_exact, min(cands), max(cands)


# ---------------------------------------------------------------------------
# NUM-05 — Coherencia y simetría logarítmica/lineal de IC 95 %
# ---------------------------------------------------------------------------

def check_ci_consistency(
    *,
    measure_type: str,
    est_raw: str,
    lcl_raw: str,
    ucl_raw: str,
    rel_tolerance: float = 0.08,
    asymmetric_ci_declared: bool = False,
) -> tuple[bool, str | None, str]:
    """Evalúa coherencia (estimador dentro de IC) y simetría logarítmica/lineal del IC 95 %.

    Retorna (es_consistente, tipo_error, detalle_evidencia).
    """
    est_s = est_raw.strip().replace(",", ".")
    lcl_s = lcl_raw.strip().replace(",", ".")
    ucl_s = ucl_raw.strip().replace(",", ".")
    est, lcl, ucl = float(est_s), float(lcl_s), float(ucl_s)

    if lcl > ucl:
        return (
            False,
            "inverted_bounds",
            f"{measure_type} = {est_s} (IC 95 %: {lcl_s}–{ucl_s}): límite inferior ({lcl_s}) mayor que límite superior ({ucl_s}).",
        )
    if est < lcl or est > ucl:
        return (
            False,
            "estimate_outside_ci",
            f"{measure_type} = {est_s} está fuera de su propio IC 95 % [{lcl_s}, {ucl_s}].",
        )

    if asymmetric_ci_declared:
        return True, None, ""

    is_ratio = measure_type.upper() in ("OR", "AOR", "RR", "ARR", "HR", "AHR", "IRR")

    def _eps(s: str) -> float:
        dec = len(s.split(".")[1]) if "." in s else 0
        return 0.5 * (10 ** (-dec))

    e_est, e_lcl, e_ucl = _eps(est_s), _eps(lcl_s), _eps(ucl_s)

    if is_ratio:
        if est <= 0 or lcl <= 0 or ucl <= 0:
            return (
                False,
                "nonpositive_ratio",
                f"{measure_type} = {est_s} [{lcl_s}, {ucl_s}] contiene valores no positivos imposibles para una razón.",
            )
        log_est = math.log(est)
        log_lcl = math.log(lcl)
        log_ucl = math.log(ucl)
        half_width = (log_ucl - log_lcl) / 2.0
        if half_width < 1e-6:
            return True, None, ""
        # Calcular rango mínimo de asimetría posible dentro de la tolerancia de redondeo
        min_lcl = max(1e-9, lcl - e_lcl)
        max_lcl = lcl + e_lcl
        min_ucl = max(1e-9, ucl - e_ucl)
        max_ucl = ucl + e_ucl
        min_est = max(1e-9, est - e_est)
        max_est = est + e_est

        mid_lo = 0.5 * (math.log(min_lcl) + math.log(min_ucl))
        mid_hi = 0.5 * (math.log(max_lcl) + math.log(max_ucl))
        # Si el intervalo [ln(min_est), ln(max_est)] se solapa con [mid_lo, mid_hi], es consistente por redondeo
        if math.log(max_est) >= mid_lo and math.log(min_est) <= mid_hi:
            return True, None, ""

        midpoint = 0.5 * (log_lcl + log_ucl)
        rel_asym = abs(log_est - midpoint) / half_width
        if rel_asym > rel_tolerance:
            expected_est = math.exp(midpoint)
            return (
                False,
                "log_asymmetry",
                (
                    f"Asimetría logarítmica en {measure_type} = {est_s} (IC 95 %: {lcl_s}–{ucl_s}): "
                    f"ln(est)={log_est:.4f} vs. punto medio logarítmico={midpoint:.4f} "
                    f"(estimador implícito por simetría={expected_est:.2f}, asimetría relativa={rel_asym * 100:.1f} %)."
                ),
            )
    else:
        half_width = (ucl - lcl) / 2.0
        if half_width < 1e-6:
            return True, None, ""
        mid_lo = 0.5 * ((lcl - e_lcl) + (ucl - e_ucl))
        mid_hi = 0.5 * ((lcl + e_lcl) + (ucl + e_ucl))
        if (est + e_est) >= mid_lo and (est - e_est) <= mid_hi:
            return True, None, ""
        midpoint = 0.5 * (lcl + ucl)
        rel_asym = abs(est - midpoint) / half_width
        if rel_asym > rel_tolerance:
            return (
                False,
                "linear_asymmetry",
                (
                    f"Asimetría lineal en {measure_type} = {est_s} (IC 95 %: {lcl_s}–{ucl_s}): "
                    f"punto medio esperado={midpoint:.2f} (asimetría relativa={rel_asym * 100:.1f} %)."
                ),
            )

    return True, None, ""


# ---------------------------------------------------------------------------
# Orquestador de Familia 4 (NUM-01..08, PSI-01, SYN-01..02)
# ---------------------------------------------------------------------------

_GRIM_EXPLICIT_RE = re.compile(
    r"(?:(?:Likert|score|puntaje|escala|item|[ií]tem|PHQ|GAD|VAS|EVA)[^\n.;]{0,60})?"
    r"\b(?:n|N)\s*=\s*(\d{1,3})\b[^\n.;]{0,40}?"
    r"(?:mean|media|M)\s*=\s*(\d+[.,]\d{1,2})"
    r"(?:[^\n.;]{0,20}?(?:SD|DE|s)\s*=\s*(\d+[.,]\d{2}))?",
    re.IGNORECASE,
)

_GRIM_COMPACT_RE = re.compile(
    r"\b(?:score|puntaje|escala|Likert|item|[ií]tem)\b[^\n.;]{0,40}?"
    r"(\d+[.,]\d{1,2})\s*(?:±|\+/-|\()\s*(?:SD\s*=\s*|DE\s*=\s*)?(\d+[.,]\d{2})\)?[^\n.;]{0,30}?\b(?:n|N)\s*=\s*(\d{1,3})\b",
    re.IGNORECASE,
)

_STAT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "t",
        re.compile(
            r"\bt\s*\(\s*(\d+(?:[.,]\d+)?)\s*\)\s*=\s*([+-]?\d+(?:[.,]\d+)?)\s*[,;]\s*p\s*(=|<|>|<=|>=|≤|≥)\s*(0?[.,]\d+)",
            re.IGNORECASE,
        ),
    ),
    (
        "f",
        re.compile(
            r"\bF\s*\(\s*(\d+(?:[.,]\d+)?)\s*[,;]\s*(\d+(?:[.,]\d+)?)\s*\)\s*=\s*(\d+(?:[.,]\d+)?)\s*[,;]\s*p\s*(=|<|>|<=|>=|≤|≥)\s*(0?[.,]\d+)",
            re.IGNORECASE,
        ),
    ),
    (
        "chi2",
        re.compile(
            r"(?:χ2|χ²|chi2|chi-square|X2|X²)\s*\(\s*(?:df\s*=\s*|gl\s*=\s*)?(\d+)\s*(?:,\s*[nN]\s*=\s*\d+)?\s*\)\s*=\s*(\d+(?:[.,]\d+)?)\s*[,;]\s*p\s*(=|<|>|<=|>=|≤|≥)\s*(0?[.,]\d+)",
            re.IGNORECASE,
        ),
    ),
    (
        "r",
        re.compile(
            r"\br\s*\(\s*(\d+)\s*\)\s*=\s*([+-]?0?[.,]\d+)\s*[,;]\s*p\s*(=|<|>|<=|>=|≤|≥)\s*(0?[.,]\d+)",
            re.IGNORECASE,
        ),
    ),
    (
        "z",
        re.compile(
            r"\b[zZ]\s*=\s*([+-]?\d+(?:[.,]\d+)?)\s*[,;]\s*p\s*(=|<|>|<=|>=|≤|≥)\s*(0?[.,]\d+)",
        ),
    ),
]

_CI_RE = re.compile(
    r"\b(aOR|OR|aRR|RR|aHR|HR|IRR|MD|SMD)\s*\)?\s*(?:=|:)?\s*([+-]?\d+(?:[.,]\d+)?)\s*"
    r"(?:[,;(]\s*|[\[(]\s*|\s+)(?:95\s*%\s*CI|IC\s*95\s*%|95\s*%\s*IC)\s*(?::|=)?\s*"
    r"([+-]?\d+(?:[.,]\d+)?)\s*(?:to|a|[-–—]|,)\s*([+-]?\d+(?:[.,]\d+)?)\s*(?:\)|\])?",
    re.IGNORECASE,
)

_CI_CONTINUOUS_RE = re.compile(
    r"(?<![A-Za-z0-9./-])([+-]?\d+(?:[.,]\d+)?)\s*[\[(]\s*"
    r"(?:95\s*%\s*CI|IC\s*95\s*%|95\s*%\s*IC)\s*(?::|=)?\s*"
    r"([+-]?\d+(?:[.,]\d+)?)\s*(?:to|a|–|—|,|\s+-\s+)\s*([+-]?\d+(?:[.,]\d+)?)\s*[\])]",
    re.IGNORECASE,
)


def extract_ci_triplets(body_text: str) -> list[tuple[str, str, str, str, int, int]]:
    """Extrae tripletas (measure, est, lcl, ucl, start, end) de IC 95 % clínicos (razones y estimadores continuos)."""
    # Normalizar signo menos Unicode (−) y saltos de línea dentro de un IC
    norm = body_text.replace("\u2212", "-").replace("\u00a0", " ").replace("\u2009", " ")
    results: list[tuple[str, str, str, str, int, int]] = []
    occupied_spans: list[tuple[int, int]] = []

    for m in _CI_RE.finditer(norm):
        results.append((m.group(1), m.group(2), m.group(3), m.group(4), m.start(), m.end()))
        occupied_spans.append((m.start(), m.end()))

    for m in _CI_CONTINUOUS_RE.finditer(norm):
        s, e = m.start(), m.end()
        if any(not (e <= os or s >= oe) for os, oe in occupied_spans):
            continue
        results.append(("EST", m.group(1), m.group(2), m.group(3), s, e))
        occupied_spans.append((s, e))

    results.sort(key=lambda item: item[4])
    return results


_FRAC_PCT_RE = re.compile(
    r"\b(\d+)\s*/\s*(\d+)\s*\(\s*(\d+(?:[.,]\d+)?)\s*%\s*\)"
)


def run_statistical_checks(
    *,
    pkg: LoadedPackage,
    anonymized_text: str,
    anonymized_sections: dict[str, str],
    design: str,
    config: dict[str, Any],
) -> tuple[list[Finding], list[str], list[str], list[str], list[RuleNotVerified]]:
    """Ejecuta NUM-01..09, PSI-01 y SYN-01..02 respetando matriz de aplicabilidad."""
    findings: list[Finding] = []
    executed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    not_verified: list[RuleNotVerified] = []

    if pkg.is_scanned_pdf:
        for rid in (
            "NUM-01", "NUM-02", "NUM-03", "NUM-04", "NUM-05",
            "NUM-06", "NUM-07", "NUM-08", "NUM-09", "PSI-01", "SYN-01", "SYN-02",
        ):
            not_verified.append(RuleNotVerified(rid, "PDF_SIN_CAPA_TEXTO_OCR_REQUERIDO", "Sin capa de texto."))
        return findings, executed, passed, not_applicable, not_verified

    body_text = "\n".join(v for k, v in anonymized_sections.items() if k != "references")
    thresholds = config.get("thresholds", {})
    lang = pkg.language

    app_num = is_rule_applicable(design, "NUM", config)
    if app_num == "NA":
        not_applicable.extend(["NUM-01", "NUM-02", "NUM-03", "NUM-04", "NUM-05", "NUM-06", "NUM-07", "NUM-08", "NUM-09"])
    else:
        # --- NUM-01 (GRIM) y NUM-02 (GRIMMER) ---
        executed.extend(["NUM-01", "NUM-02"])
        grim_cfg = thresholds.get("num_01_grim", {})
        grimmer_cfg = thresholds.get("num_02_grimmer", {})
        sys_grim = int(grim_cfg.get("systematic_failure_count", 3))
        sys_grimmer = int(grimmer_cfg.get("systematic_failure_count", 3))

        is_weighted_or_adjusted = bool(
            re.search(r"\b(?:weighted\s+mean|adjusted\s+mean|media\s+ponderada|media\s+ajustada)\b", body_text, re.IGNORECASE)
        )
        discrete_context_re = re.compile(
            r"\b(?:Likert|score|puntaje|escala|item|[ií]tem|PHQ|GAD|Beck|VAS|EVA|integer|entero|discrete|discret)\b",
            re.IGNORECASE,
        )

        grim_candidates: list[tuple[int, str, str | None, str]] = []
        seen_grim: set[tuple[int, str, str | None]] = set()
        for m in _GRIM_EXPLICIT_RE.finditer(body_text):
            ctx = body_text[max(0, m.start() - 80) : min(len(body_text), m.end() + 40)]
            if not discrete_context_re.search(ctx):
                continue
            n_val = int(m.group(1))
            mean_s = m.group(2)
            sd_s = m.group(3)
            key = (n_val, mean_s, sd_s)
            if key not in seen_grim:
                seen_grim.add(key)
                grim_candidates.append((n_val, mean_s, sd_s, m.group(0).strip()))

        for m in _GRIM_COMPACT_RE.finditer(body_text):
            mean_s, sd_s, n_val = m.group(1), m.group(2), int(m.group(3))
            key = (n_val, mean_s, sd_s)
            if key not in seen_grim:
                seen_grim.add(key)
                grim_candidates.append((n_val, mean_s, sd_s, m.group(0).strip()))

        if is_weighted_or_adjusted and grim_candidates:
            not_verified.append(
                RuleNotVerified("NUM-01", "MEDIAS_PONDERADAS_O_AJUSTADAS", "El texto menciona medias ponderadas/ajustadas; abstención GRIM aplicada.")
            )
            not_verified.append(
                RuleNotVerified("NUM-02", "MEDIAS_PONDERADAS_O_AJUSTADAS", "Abstención GRIMMER aplicada por medias ponderadas/ajustadas.")
            )
        else:
            grim_failures: list[tuple[int, str, str]] = []
            grimmer_failures: list[tuple[int, str, str, str]] = []
            for n_val, mean_s, sd_s, snippet in grim_candidates:
                if not grim_test(mean_s, n_val):
                    grim_failures.append((n_val, mean_s, snippet))
                elif sd_s is not None and not grimmer_test(mean_s, sd_s, n_val):
                    grimmer_failures.append((n_val, mean_s, sd_s, snippet))

            grim_pattern = (
                PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value
                if len(grim_failures) >= sys_grim
                else PatternClass.PROBABLE_ERROR_HONESTO.value
            )
            for n_val, mean_s, snippet in grim_failures:
                findings.append(
                    make_finding(
                        rule_id="NUM-01",
                        family=FamilyCode.NUM.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=grim_pattern,
                        location=pkg.manuscript_name,
                        evidence=(
                            f"Fallo GRIM: media={mean_s} con N={n_val} es aritméticamente imposible para escala entera "
                            f"(ni half-up ni half-to-even). Fragmento: '{snippet}'."
                        ),
                        normalized_target=f"grim:N={n_val}:mean={mean_s}",
                        evidence_fingerprint=f"grim_fail:{n_val}:{mean_s}",
                    )
                )

            grimmer_pattern = (
                PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value
                if len(grimmer_failures) >= sys_grimmer
                else PatternClass.PROBABLE_ERROR_HONESTO.value
            )
            for n_val, mean_s, sd_s, snippet in grimmer_failures:
                findings.append(
                    make_finding(
                        rule_id="NUM-02",
                        family=FamilyCode.NUM.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=grimmer_pattern,
                        location=pkg.manuscript_name,
                        evidence=(
                            f"Fallo GRIMMER: DE={sd_s} es aritméticamente imposible dado N={n_val} y media={mean_s} "
                            f"(falla restricción entera/paridad de sumas de cuadrados). Fragmento: '{snippet}'."
                        ),
                        normalized_target=f"grimmer:N={n_val}:mean={mean_s}:sd={sd_s}",
                        evidence_fingerprint=f"grimmer_fail:{n_val}:{mean_s}:{sd_s}",
                    )
                )

            if not grim_failures:
                passed.append("NUM-01")
            if not grimmer_failures:
                passed.append("NUM-02")

        # --- NUM-03 (statcheck) ---
        executed.append("NUM-03")
        alpha = float(thresholds.get("num_03_statcheck", {}).get("alpha", 0.05))
        one_tailed_global = bool(
            re.search(r"\b(?:one-?tailed|one-?sided|unilateral|una\s+cola)\b", body_text, re.IGNORECASE)
        )
        statcheck_failed = False

        for st_type, pat in _STAT_PATTERNS:
            for m in pat.finditer(body_text):
                ctx = body_text[max(0, m.start() - 60) : min(len(body_text), m.end() + 60)]
                is_one_tailed = one_tailed_global or bool(
                    re.search(r"\b(?:one-?tailed|unilateral|una\s+cola)\b", ctx, re.IGNORECASE)
                )
                if st_type == "f":
                    df1_s, df2_s, stat_s, op_s, p_s = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
                    df1 = normalize_number_str(df1_s, lang)
                    df2 = normalize_number_str(df2_s, lang)
                elif st_type == "z":
                    stat_s, op_s, p_s = m.group(1), m.group(2), m.group(3)
                    df1, df2 = None, None
                else:
                    df1_s, stat_s, op_s, p_s = m.group(1), m.group(2), m.group(3), m.group(4)
                    df1 = normalize_number_str(df1_s, lang)
                    df2 = None

                p_rep_norm = p_s.replace(",", ".")
                if p_rep_norm.startswith("."):
                    p_rep_norm = "0" + p_rep_norm
                p_rep = float(p_rep_norm)
                p_dec = len(p_rep_norm.split(".")[1]) if "." in p_rep_norm else 2
                p_round_tol = 0.5 * (10 ** (-p_dec)) + 1e-4

                interval = _stat_p_interval(st_type, stat_s, df1, df2, is_one_tailed)
                if interval is None:
                    continue
                p_calc, p_lo, p_hi = interval

                inconsistent = False
                decision_error = False
                op_clean = op_s.strip()

                if op_clean == "=":
                    if not (p_lo - p_round_tol <= p_rep <= p_hi + p_round_tol):
                        inconsistent = True
                        if (p_rep < alpha) != (p_calc < alpha) and not (p_lo <= alpha <= p_hi):
                            decision_error = True
                elif op_clean in ("<", "<=", "≤"):
                    if p_lo > p_rep + p_round_tol:
                        inconsistent = True
                        if p_rep <= alpha and p_lo > alpha:
                            decision_error = True
                elif op_clean in (">", ">=", "≥"):
                    if p_hi < p_rep - p_round_tol:
                        inconsistent = True
                        if p_rep >= alpha and p_hi < alpha:
                            decision_error = True

                if inconsistent:
                    statcheck_failed = True
                    findings.append(
                        make_finding(
                            rule_id="NUM-03",
                            family=FamilyCode.NUM.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value if decision_error else Severity.ADVERTENCIA.value,
                            pattern_class=(
                                PatternClass.FALLO_METODOLOGICO_O_REPORTE.value
                                if decision_error
                                else PatternClass.PROBABLE_ERROR_HONESTO.value
                            ),
                            location=pkg.manuscript_name,
                            evidence=(
                                f"Discrepancia statcheck ({'CAMBIA DECISIÓN α=0.05' if decision_error else 'sin cambio de decisión'}): "
                                f"reportado '{m.group(0)}' vs. p recalculado = {p_calc:.4f} (rango por redondeo [{p_lo:.4f}, {p_hi:.4f}])."
                            ),
                            normalized_target=f"statcheck:{st_type}:{stat_s}:{df1}:{df2}",
                            evidence_fingerprint=f"rep={op_clean}{p_rep_norm}|calc={p_calc:.4f}",
                        )
                    )
        if not statcheck_failed:
            passed.append("NUM-03")

        # --- NUM-04: Cuadratura n/N, porcentajes y consistencia de N entre secciones ---
        executed.append("NUM-04")
        num04_issues: list[Finding] = []
        for m in _FRAC_PCT_RE.finditer(body_text):
            n_num, n_den = int(m.group(1)), int(m.group(2))
            pct_s = m.group(3).replace(",", ".")
            pct_rep = float(pct_s)
            pct_dec = len(pct_s.split(".")[1]) if "." in pct_s else 0
            tol = 0.5 * (10 ** (-pct_dec)) + 0.15

            if n_den == 0 or n_num > n_den:
                num04_issues.append(
                    make_finding(
                        rule_id="NUM-04",
                        family=FamilyCode.NUM.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence=f"Fracción imposible '{m.group(0)}': numerador ({n_num}) excede denominador ({n_den}).",
                        normalized_target=f"num04:impossible:{n_num}/{n_den}",
                        evidence_fingerprint=m.group(0),
                    )
                )
            else:
                pct_calc = 100.0 * n_num / n_den
                if abs(pct_calc - pct_rep) > tol:
                    num04_issues.append(
                        make_finding(
                            rule_id="NUM-04",
                            family=FamilyCode.NUM.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                            location=pkg.manuscript_name,
                            evidence=(
                                f"Error de cuadratura n/N: reportado '{m.group(0)}' pero "
                                f"{n_num}/{n_den} = {pct_calc:.2f} % (diferencia={abs(pct_calc - pct_rep):.2f} pp)."
                            ),
                            normalized_target=f"num04:pct:{n_num}/{n_den}",
                            evidence_fingerprint=f"{pct_rep:.2f}!={pct_calc:.2f}",
                        )
                    )

        # Si hay >= 2 errores de cuadratura, elevar patrón a FALLO_METODOLOGICO_O_REPORTE
        if len(num04_issues) >= 2:
            num04_issues = [
                make_finding(
                    rule_id=f.rule_id,
                    family=f.family,
                    layer=f.layer,
                    certainty=f.certainty,
                    maturity=f.maturity,
                    severity=f.severity,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=f.location,
                    evidence=f.evidence,
                    normalized_target=f"num04_multi:{f.finding_id}",
                    evidence_fingerprint=f.evidence,
                )
                for f in num04_issues
            ]
        findings.extend(num04_issues)
        if not num04_issues:
            passed.append("NUM-04")

        # --- NUM-05: Coherencia y simetría logarítmica/lineal de IC 95 % ---
        executed.append("NUM-05")
        ci_cfg = thresholds.get("num_05_ci", {})
        log_tol = float(ci_cfg.get("log_symmetry_rel_tolerance", 0.08))
        asym_declared = bool(
            re.search(
                r"\b(?:exact\s+confidence\s+interval|profile\s+likelihood|asymmetric\s+bootstrap|BCa\s+bootstrap|"
                r"distribution[\s-]+free|non-?parametric|IC\s+exacto|perfil\s+de\s+verosimilitud)\b",
                body_text,
                re.IGNORECASE,
            )
        )
        num05_failed = False
        norm_body_ci = body_text.replace("\u2212", "-").replace("\u00a0", " ").replace("\u2009", " ")
        for measure, est_s, lcl_s, ucl_s, _s_pos, e_pos in extract_ci_triplets(norm_body_ci):
            # Para estimadores continuos genéricos sin etiqueta de diferencia (EST), verificar contención y límites
            # y solo exigir simetría estricta si no hay mención de mediana/no paramétrico en el contexto.
            local_asym = asym_declared
            if measure == "EST" and not local_asym:
                ctx_ci = norm_body_ci[max(0, _s_pos - 80) : min(len(norm_body_ci), e_pos + 40)]
                if re.search(r"\b(?:median|mediana|IQR|quantile|bootstrap)\b", ctx_ci, re.IGNORECASE):
                    local_asym = True

            ok, err_kind, detail = check_ci_consistency(
                measure_type=measure,
                est_raw=est_s,
                lcl_raw=lcl_s,
                ucl_raw=ucl_s,
                rel_tolerance=log_tol,
                asymmetric_ci_declared=local_asym,
            )
            if not ok:
                num05_failed = True
                findings.append(
                    make_finding(
                        rule_id="NUM-05",
                        family=FamilyCode.NUM.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence=detail,
                        normalized_target=f"num05:{measure}:{est_s}:{lcl_s}:{ucl_s}",
                        evidence_fingerprint=f"{err_kind}:{est_s}:{lcl_s}:{ucl_s}",
                    )
                )
                continue

            # Verificar coherencia entre cruce del valor nulo y p-valor inmediato (solo para medidas con nulo conocido)
            if measure == "EST":
                continue
            tail_ctx = norm_body_ci[e_pos : min(len(norm_body_ci), e_pos + 50)]
            p_adj = re.search(r"p\s*(=|<|>)\s*(0?[.,]\d+)", tail_ctx, re.IGNORECASE)
            if p_adj:
                op_p, val_p_s = p_adj.group(1), p_adj.group(2).replace(",", ".")
                val_p = float("0" + val_p_s if val_p_s.startswith(".") else val_p_s)
                lcl_f = float(lcl_s.replace(",", "."))
                ucl_f = float(ucl_s.replace(",", "."))
                null_val = 1.0 if measure.upper() in ("OR", "AOR", "RR", "ARR", "HR", "AHR", "IRR") else 0.0
                crosses_null = lcl_f < null_val < ucl_f
                excludes_null = ucl_f < null_val or lcl_f > null_val
                if crosses_null and ((op_p == "<" and val_p <= 0.05) or (op_p == "=" and val_p < 0.045)):
                    num05_failed = True
                    findings.append(
                        make_finding(
                            rule_id="NUM-05",
                            family=FamilyCode.NUM.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=pkg.manuscript_name,
                            evidence=(
                                f"Contradicción IC 95 % vs. valor p: {measure} = {est_s} [{lcl_s}, {ucl_s}] "
                                f"cruza el valor nulo ({null_val}) pero reporta p {op_p} {val_p_s}."
                            ),
                            normalized_target=f"num05_null_p:{measure}:{est_s}",
                            evidence_fingerprint=f"crosses_null:{lcl_s}:{ucl_s}:p={val_p_s}",
                        )
                    )
                elif excludes_null and ((op_p == ">" and val_p >= 0.05) or (op_p == "=" and val_p > 0.055)):
                    num05_failed = True
                    findings.append(
                        make_finding(
                            rule_id="NUM-05",
                            family=FamilyCode.NUM.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=pkg.manuscript_name,
                            evidence=(
                                f"Contradicción IC 95 % vs. valor p: {measure} = {est_s} [{lcl_s}, {ucl_s}] "
                                f"excluye el valor nulo ({null_val}) pero reporta p {op_p} {val_p_s}."
                            ),
                            normalized_target=f"num05_excl_p:{measure}:{est_s}",
                            evidence_fingerprint=f"excludes_null:{lcl_s}:{ucl_s}:p={val_p_s}",
                        )
                    )

        if not num05_failed:
            passed.append("NUM-05")

        # --- NUM-06: Últimos dígitos, rangos fisiológicos imposibles y Carlisle (EXPERIMENTAL) ---
        executed.append("NUM-06")
        num06_findings = _run_num06_carlisle_and_digits(pkg, body_text, design, thresholds)
        findings.extend(num06_findings)
        if not num06_findings:
            passed.append("NUM-06")

        # --- NUM-07: Cálculo de potencia / justificación a priori de N ---
        executed.append("NUM-07")
        has_power = bool(
            re.search(
                r"\b(?:power\s+(?:calculation|analysis|of\s+\d+)|statistical\s+power|sample\s+size\s+calculation|"
                r"G\*Power|potencia\s+estad[ií]stica|c[aá]lculo\s+de(?:l)?\s+tama[nñ]o\s+muestral|poder\s+estad[ií]stico|"
                r"80\s*%\s+(?:power|potencia)|90\s*%\s+(?:power|potencia))\b",
                body_text,
                re.IGNORECASE,
            )
        )
        if not has_power and design in ("ECA", "Observacional"):
            findings.append(
                make_finding(
                    rule_id="NUM-07",
                    family=FamilyCode.NUM.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"No se localizó cálculo de potencia estadística ni justificación a priori del tamaño muestral (diseño {design}).",
                    normalized_target=f"{pkg.manuscript_name}:power_missing",
                    evidence_fingerprint=f"missing_power:{design}",
                )
            )
        else:
            passed.append("NUM-07")

        # --- NUM-08: Reporte de tamaño del efecto junto a valores p ---
        executed.append("NUM-08")
        has_p_vals = bool(re.search(r"\bp\s*(?:=|<|>|≤|≥)\s*0?[.,]\d+", body_text, re.IGNORECASE))
        has_effect_size = bool(
            re.search(
                r"\b(?:Cohen'?s?\s*d|Hedges'?\s*g|effect\s+size|tama[nñ]o\s+del\s+efecto|"
                r"odds\s+ratio|hazard\s+ratio|risk\s+ratio|mean\s+difference|diferencia\s+de\s+medias|"
                r"\b(?:aOR|OR|RR|HR|MD|SMD)\b|eta-?squared|η2|η²|\bd\s*=\s*[+-]?\d)\b",
                body_text,
                re.IGNORECASE,
            )
        )
        if has_p_vals and not has_effect_size:
            findings.append(
                make_finding(
                    rule_id="NUM-08",
                    family=FamilyCode.NUM.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence="El manuscrito reporta valores p pero no se localizó reporte explícito de tamaño del efecto (d, r, OR, RR, HR, MD).",
                    normalized_target=f"{pkg.manuscript_name}:effect_size_missing",
                    evidence_fingerprint="missing_effect_size",
                )
            )
        else:
            passed.append("NUM-08")

        # --- NUM-09: Secuencias numéricas duplicadas en bloques distintos (EXPERIMENTAL) ---
        executed.append("NUM-09")
        body_paragraphs_text = "\n\n".join(
            v for k, v in anonymized_sections.items() if k != "references" and v.strip()
        )
        num09_findings = detect_duplicate_numeric_sequences(pkg, body_paragraphs_text)
        findings.extend(num09_findings)
        if not num09_findings:
            passed.append("NUM-09")

    # --- PSI-01: Confiabilidad muestral (Cronbach alpha / McDonald omega) ---
    app_psi = is_rule_applicable(design, "PSI-01", config)
    uses_psychometric_scale = bool(
        re.search(
            r"\b(?:questionnaire|cuestionario|Likert|PHQ-?9|GAD-?7|SF-?36|Beck\s+Depression|psychometric|psicom[eé]tric|inventory|inventario)\b",
            body_text,
            re.IGNORECASE,
        )
    )
    if app_psi == "NA" or not uses_psychometric_scale:
        not_applicable.append("PSI-01")
    else:
        executed.append("PSI-01")
        has_reliability = bool(
            re.search(
                r"(?:Cronbach|McDonald|alfa\s+de\s+Cronbach|alpha\s*=\s*0?[.,]\d+|α\s*=\s*0?[.,]\d+|ω\s*=\s*0?[.,]\d+|omega\s*=\s*0?[.,]\d+)",
                body_text,
                re.IGNORECASE,
            )
        )
        if not has_reliability:
            findings.append(
                make_finding(
                    rule_id="PSI-01",
                    family=FamilyCode.PSI.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence="Se emplean escalas o cuestionarios psicométricos sin reportar confiabilidad muestral (α de Cronbach u ω de McDonald) en la propia muestra.",
                    normalized_target=f"{pkg.manuscript_name}:psi01_missing",
                    evidence_fingerprint="missing_sample_reliability",
                )
            )
        else:
            passed.append("PSI-01")

    # --- SYN-01 y SYN-02: Doble conteo de cohortes y heterogeneidad / sesgo de publicación ---
    app_syn = is_rule_applicable(design, "SYN", config)
    if app_syn == "NA":
        not_applicable.extend(["SYN-01", "SYN-02"])
    else:
        executed.extend(["SYN-01", "SYN-02"])
        # SYN-01: posible doble conteo de cohortes en tablas de estudios incluidos (EXPERIMENTAL)
        syn01_issue = False
        for tbl in pkg.manuscript_tables:
            cohort_keys: dict[str, int] = {}
            for row in tbl.rows:
                if len(row) >= 2:
                    # Normalizar clave autor/cohorte + país o institución
                    key = re.sub(r"\s+", " ", f"{row[0]}|{row[1]}".strip().lower())
                    if len(key) > 5:
                        cohort_keys[key] = cohort_keys.get(key, 0) + 1
            dups = sorted(k for k, cnt in cohort_keys.items() if cnt >= 2)
            if dups:
                syn01_issue = True
                findings.append(
                    make_finding(
                        rule_id="SYN-01",
                        family=FamilyCode.SYN.value,
                        layer="Capa 1",
                        certainty=Certainty.HEUR.value,
                        maturity=Maturity.EXPERIMENTAL.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=f"{pkg.manuscript_name} ({tbl.caption[:60]})",
                        evidence=f"Posible doble conteo o sobreposición de cohortes repetidas en tabla de síntesis: {dups[:3]}.",
                        normalized_target=f"syn01:{dups[0]}",
                        evidence_fingerprint=",".join(dups[:3]),
                        human_review_required=True,
                    )
                )
        if not syn01_issue:
            passed.append("SYN-01")

        # SYN-02: Heterogeneidad (I², tau², Q) y sesgo de publicación
        has_het = bool(re.search(r"(?:I2|I²|I\^2|tau2|τ²|Cochran'?s?\s*Q|heterogeneidad|heterogeneity)", body_text, re.IGNORECASE))
        has_pub_bias = bool(
            re.search(r"(?:funnel\s+plot|Egger|Begg|publication\s+bias|sesgo\s+de\s+publicaci[oó]n|gr[aá]fico\s+de\s+embudo)", body_text, re.IGNORECASE)
        )
        if not has_het or not has_pub_bias:
            missing_syn = []
            if not has_het:
                missing_syn.append("heterogeneidad (I²/τ²/Q)")
            if not has_pub_bias:
                missing_syn.append("sesgo de publicación (funnel plot/Egger)")
            findings.append(
                make_finding(
                    rule_id="SYN-02",
                    family=FamilyCode.SYN.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"Síntesis cuantitativa/RS sin reporte explícito de: {', '.join(missing_syn)}.",
                    normalized_target=f"{pkg.manuscript_name}:syn02_missing",
                    evidence_fingerprint=",".join(missing_syn),
                )
            )
        else:
            passed.append("SYN-02")

    return findings, executed, passed, not_applicable, not_verified


_PHYSIOLOGICAL_RANGES: list[tuple[re.Pattern[str], float, float, str]] = [
    (re.compile(r"^(?:age|edad)(?:_years|_anos)?$", re.IGNORECASE), 0.0, 125.0, "edad (0–125 años)"),
    (re.compile(r"^(?:sbp|pas|systolic_bp)$", re.IGNORECASE), 30.0, 320.0, "PAS (30–320 mmHg)"),
    (re.compile(r"^(?:dbp|pad|diastolic_bp)$", re.IGNORECASE), 15.0, 220.0, "PAD (15–220 mmHg)"),
    (re.compile(r"^(?:bmi|imc)$", re.IGNORECASE), 8.0, 120.0, "IMC (8–120 kg/m²)"),
    (re.compile(r"^(?:hr|heart_rate|fc)$", re.IGNORECASE), 15.0, 300.0, "FC (15–300 lpm)"),
    (re.compile(r"^(?:spo2|sat_o2)$", re.IGNORECASE), 0.0, 100.0, "SpO2 (0–100 %)"),
    (re.compile(r"^(?:hba1c)$", re.IGNORECASE), 2.0, 25.0, "HbA1c (2–25 %)"),
]


def _run_num06_carlisle_and_digits(
    pkg: LoadedPackage,
    body_text: str,
    design: str,
    thresholds: dict[str, Any],
) -> list[Finding]:
    """Ejecuta NUM-06 (EXPERIMENTAL, ADVERTENCIA): rangos fisiológicos, uniformidad últimos dígitos y Stouffer/Carlisle."""
    cfg = thresholds.get("num_06_carlisle", {})
    p_cut = float(cfg.get("p_cutoff", 0.001))
    min_k = int(cfg.get("min_baseline_vars", 10))
    min_n_digits = int(cfg.get("min_values_digits", 50))
    out: list[Finding] = []

    # 1. Rangos fisiológicos imposibles en microdatos (excluyendo códigos centinela manejados por TAB-04)
    sentinel_vals = {float(x) for x in thresholds.get("tab_04", {}).get("sentinel_values", [999, -99, 888, -999, 9999])}
    all_last_digits: list[int] = []
    for ds in pkg.tabular_datasets:
        for c_idx, col in enumerate(ds.columns):
            col_vals: list[float] = []
            for row in ds.raw_rows:
                if c_idx >= len(row):
                    continue
                raw = row[c_idx].strip()
                val = normalize_number_str(raw, pkg.language)
                if val is not None:
                    col_vals.append(val)
                    # Último dígito de valores decimales o enteros no-ID
                    if not re.match(r"^(?:id|patient_id|subj|subject_id)$", col, re.IGNORECASE):
                        digits_only = re.findall(r"\d", raw)
                        if digits_only:
                            all_last_digits.append(int(digits_only[-1]))
            for pat, lo, hi, desc in _PHYSIOLOGICAL_RANGES:
                if pat.match(col):
                    bad = [v for v in col_vals if (v < lo or v > hi) and v not in sentinel_vals]
                    if bad:
                        out.append(
                            make_finding(
                                rule_id="NUM-06",
                                family=FamilyCode.NUM.value,
                                layer="Capa 1",
                                certainty=Certainty.DET.value,
                                maturity=Maturity.EXPERIMENTAL.value,
                                severity=Severity.ADVERTENCIA.value,
                                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                                location=f"{ds.name} (col: {col})",
                                evidence=f"Valores fisiológicamente imposibles detectados fuera de {desc}: {bad[:5]}.",
                                normalized_target=f"num06:phys:{ds.name}:{col}",
                                evidence_fingerprint=f"phys:{col}:{len(bad)}",
                                human_review_required=True,
                            )
                        )

    # 2. Uniformidad de últimos dígitos (chi2 goodness of fit)
    if len(all_last_digits) >= min_n_digits:
        counts = np.bincount(np.array(all_last_digits, dtype=int), minlength=10)
        chi2_stat, p_val = stats.chisquare(counts)
        if float(p_val) < p_cut:
            out.append(
                make_finding(
                    rule_id="NUM-06",
                    family=FamilyCode.NUM.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=(
                        f"Desviación significativa en uniformidad de últimos dígitos (n={len(all_last_digits)}): "
                        f"χ²(9)={float(chi2_stat):.2f}, p={float(p_val):.6f} (< {p_cut}); requiere convergencia con otras señales."
                    ),
                    normalized_target=f"{pkg.manuscript_name}:last_digits",
                    evidence_fingerprint=f"digits:{float(chi2_stat):.2f}",
                    human_review_required=True,
                )
            )

    # 3. Prueba Stouffer / Carlisle sobre p-valores basales en Tabla 1 de ECA
    if design == "ECA":
        baseline_ps: list[float] = []
        for tbl in pkg.manuscript_tables:
            if re.search(r"(?:table\s*1|tabla\s*1|baseline|basales|caracter[ií]sticas)", tbl.caption, re.IGNORECASE):
                for row in tbl.rows:
                    for cell in row:
                        m_p = re.match(r"^(?:p\s*=\s*)?(0[.,]\d{2,4})$", cell.strip(), re.IGNORECASE)
                        if m_p:
                            pv = float(m_p.group(1).replace(",", "."))
                            if 0.0 < pv < 1.0:
                                baseline_ps.append(pv)
        if len(baseline_ps) >= min_k:
            # Stouffer Z-test sobre p-valores basales (Carlisle 2017)
            zs = [float(stats.norm.isf(pv)) for pv in baseline_ps]
            z_stouffer = sum(zs) / math.sqrt(len(zs))
            p_stouffer = float(2.0 * stats.norm.sf(abs(z_stouffer)))
            if p_stouffer < p_cut:
                out.append(
                    make_finding(
                        rule_id="NUM-06",
                        family=FamilyCode.NUM.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.EXPERIMENTAL.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=f"{pkg.manuscript_name} (Tabla 1 basal)",
                        evidence=(
                            f"Distribución improbable de {len(baseline_ps)} p-valores basales en ECA "
                            f"(Stouffer Z={z_stouffer:.2f}, p={p_stouffer:.6f} < {p_cut}); señal experimental."
                        ),
                        normalized_target=f"{pkg.manuscript_name}:carlisle_table1",
                        evidence_fingerprint=f"stouffer:{z_stouffer:.2f}",
                        human_review_required=True,
                    )
                )

    return out


# ---------------------------------------------------------------------------
# NUM-09 — Secuencias numéricas duplicadas en párrafos o bloques tabulares distintos
# ---------------------------------------------------------------------------

_NUM09_NOISE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"https?://\S+", re.IGNORECASE),
    re.compile(r"\b10\.\d{4,9}/\S+", re.IGNORECASE),
    re.compile(r"\b\d{4}-\d{4}-\d{4}-\d{3}[\dX]\b"),
    re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b"),
    re.compile(r"\bv?\d+\.\d+\.\d+(?:\.\d+)?\b", re.IGNORECASE),
    re.compile(r"\[\s*\d+(?:\s*[,;–\-]\s*\d+)*\s*\]"),
    re.compile(r"\(\s*\d+(?:\s*[,;–\-]\s*\d+){2,}\s*\)"),
    re.compile(r"\b(?:pp?\.|pages?|p[aá]gs?\.?)\s*\d+(?:\s*[–\-]\s*\d+)?\b", re.IGNORECASE),
)

_NUM09_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_/.])([+-]?\d+(?:,\d{3})*(?:[.,]\d+)?)(?![A-Za-z0-9_/.])"
)
_THOUSANDS_INT_RE = re.compile(r"^[+-]?\d{1,3}(?:,\d{3})+$")

_STANDARD_BOILERPLATE_NUMBERS: frozenset[float] = frozenset(
    {
        0.0, 0.001, 0.005, 0.01, 0.05, 0.1, 0.2, 0.25, 0.5, 0.75,
        0.9, 0.95, 0.99, 1.0, 5.0, 10.0, 25.0, 50.0, 75.0, 90.0, 95.0, 99.0, 100.0,
    }
)


def _strip_num09_noise(text: str) -> str:
    cleaned = text.replace("\u2212", "-").replace("\u00a0", " ")
    for pat in _NUM09_NOISE_PATTERNS:
        cleaned = pat.sub(" ", cleaned)
    return cleaned


def _extract_num09_tokens(text: str) -> list[tuple[str, float, bool]]:
    """Extrae tokens numéricos normalizados (clave, float, tiene_decimal) filtrando años 1900–2030."""
    cleaned = _strip_num09_noise(text)
    tokens: list[tuple[str, float, bool]] = []
    for m in _NUM09_TOKEN_RE.finditer(cleaned):
        raw = m.group(1)
        if _THOUSANDS_INT_RE.match(raw):
            norm = raw.replace(",", "")
            has_decimal = False
        elif "," in raw and "." not in raw:
            norm = raw.replace(",", ".")
            has_decimal = True
        else:
            norm = raw.replace(",", "")
            has_decimal = "." in norm
        try:
            val = float(norm)
        except ValueError:
            continue
        if not math.isfinite(val):
            continue
        if not has_decimal and 1900.0 <= val <= 2030.0:
            continue
        canon = norm.lstrip("+")
        tokens.append((canon, val, has_decimal))
    return tokens


def _is_nontrivial_num09_window(window: list[tuple[str, float, bool]], min_window: int) -> bool:
    if len(window) < min_window:
        return False
    # Exigir al menos 3 números con decimales explícitos (descarta listas de enteros/índices)
    decimal_count = sum(1 for _, _, is_dec in window if is_dec)
    if decimal_count < 3:
        return False
    vals = [v for _, v, _ in window]
    if len(set(vals)) < 3:
        return False
    # Filtrar progresiones aritméticas/monótonas triviales (ej. 1, 2, 3, 4, 5 o 0.1, 0.2, 0.3, 0.4, 0.5)
    diffs = [vals[i + 1] - vals[i] for i in range(len(vals) - 1)]
    if diffs and (max(diffs) - min(diffs)) <= 1e-6:
        return False
    # Filtrar escalas/rejillas estrictamente monótonas de pasos gruesos (ej. 0.1, 0.2, 0.3, 0.5, 1, 2)
    strictly_mono = all(d > 0 for d in diffs) or all(d < 0 for d in diffs)
    if strictly_mono and all(abs(v * 20.0 - round(v * 20.0)) <= 1e-6 for v in vals):
        return False
    # Filtrar secuencias compuestas exclusivamente por umbrales/percentiles estándar repetidos
    if all(v in _STANDARD_BOILERPLATE_NUMBERS for v in vals):
        return False
    return True


def _normalize_block_text(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def _snippet(text: str, limit: int = 180) -> str:
    flat = re.sub(r"\s+", " ", text).strip()
    return flat if len(flat) <= limit else flat[: limit - 1].rstrip() + "…"


def _find_duplicate_windows_in_pool(
    blocks: list[tuple[str, str, list[tuple[str, float, bool]]]],
    *,
    min_window: int,
) -> list[tuple[str, str, str, str, tuple[str, ...]]]:
    """Localiza ventanas numéricas >= min_window repetidas entre bloques distintos de un mismo pool."""
    # Índice determinista: k-grama -> lista ordenada de (block_idx, token_offset)
    kgram_index: dict[tuple[str, ...], list[tuple[int, int]]] = {}
    for b_idx, (_, _, tokens) in enumerate(blocks):
        if len(tokens) < min_window:
            continue
        for i in range(len(tokens) - min_window + 1):
            win = tokens[i : i + min_window]
            if not _is_nontrivial_num09_window(win, min_window):
                continue
            key = tuple(tok[0] for tok in win)
            kgram_index.setdefault(key, []).append((b_idx, i))

    best_by_pair: dict[tuple[int, int], tuple[int, tuple[str, ...]]] = {}
    for key in sorted(kgram_index.keys()):
        occs = kgram_index[key]
        if len(occs) < 2:
            continue
        for idx_a in range(len(occs)):
            b_a, pos_a = occs[idx_a]
            for idx_b in range(idx_a + 1, len(occs)):
                b_b, pos_b = occs[idx_b]
                if b_a == b_b:
                    continue
                pair = (min(b_a, b_b), max(b_a, b_b))
                toks_a = blocks[b_a][2]
                toks_b = blocks[b_b][2]
                # Extender de forma maximal el tramo coincidente desde (pos_a, pos_b)
                length = min_window
                while (
                    pos_a + length < len(toks_a)
                    and pos_b + length < len(toks_b)
                    and toks_a[pos_a + length][0] == toks_b[pos_b + length][0]
                ):
                    length += 1
                ext_win = toks_a[pos_a : pos_a + length]
                if not _is_nontrivial_num09_window(ext_win, min_window):
                    continue
                ext_keys = tuple(tok[0] for tok in ext_win)
                prev = best_by_pair.get(pair)
                if prev is None or length > prev[0] or (length == prev[0] and ext_keys < prev[1]):
                    best_by_pair[pair] = (length, ext_keys)

    results: list[tuple[str, str, str, str, tuple[str, ...]]] = []
    for (b_a, b_b) in sorted(best_by_pair.keys()):
        _, seq_keys = best_by_pair[(b_a, b_b)]
        label_a, raw_a, _ = blocks[b_a]
        label_b, raw_b, _ = blocks[b_b]
        results.append((label_a, raw_a, label_b, raw_b, seq_keys))
    return results


def detect_duplicate_numeric_sequences(
    pkg: LoadedPackage,
    body_text: str,
    *,
    min_window: int = 5,
    max_findings: int = 10,
) -> list[Finding]:
    """Detecta secuencias de >= 5 números reales con decimales repetidas en bloques distintos (NUM-09)."""
    text_blocks: list[tuple[str, str, list[tuple[str, float, bool]]]] = []
    for idx, para in enumerate(re.split(r"\n\s*\n+", body_text or ""), start=1):
        stripped = para.strip()
        if len(stripped) < 12:
            continue
        toks = _extract_num09_tokens(stripped)
        if len(toks) >= min_window:
            text_blocks.append((f"Párrafo #{idx}", stripped, toks))

    table_blocks: list[tuple[str, str, list[tuple[str, float, bool]]]] = []
    for t_idx, tbl in enumerate(pkg.manuscript_tables, start=1):
        cap = tbl.caption.strip() if tbl.caption else f"Tabla #{t_idx}"
        row_blocks_added = 0
        for r_idx, row in enumerate(tbl.rows, start=1):
            row_txt = " | ".join(c.strip() for c in row if c.strip())
            if not row_txt:
                continue
            toks = _extract_num09_tokens(row_txt)
            if len(toks) >= min_window:
                table_blocks.append((f"{cap} (fila {r_idx})", row_txt, toks))
                row_blocks_added += 1
        if row_blocks_added == 0 and tbl.rows:
            whole_txt = " ; ".join(
                " | ".join(c.strip() for c in row if c.strip())
                for row in tbl.rows
                if any(c.strip() for c in row)
            )
            toks = _extract_num09_tokens(whole_txt)
            if len(toks) >= min_window:
                table_blocks.append((cap, whole_txt, toks))

    matches: list[tuple[str, str, str, str, tuple[str, ...]]] = []
    matches.extend(_find_duplicate_windows_in_pool(text_blocks, min_window=min_window))
    matches.extend(_find_duplicate_windows_in_pool(table_blocks, min_window=min_window))

    # Si alguna tabla no está ya contenida textualmente en body_text (ej. DOCX), cruzar bloques de texto y tabla
    body_norm = _normalize_block_text(body_text or "")
    extra_table_blocks = [
        tb for tb in table_blocks
        if _normalize_block_text(tb[1]) and _normalize_block_text(tb[1]) not in body_norm
    ]
    if text_blocks and extra_table_blocks:
        combined = text_blocks + extra_table_blocks
        n_text = len(text_blocks)
        for label_a, raw_a, label_b, raw_b, seq_keys in _find_duplicate_windows_in_pool(combined, min_window=min_window):
            is_a_text = any(tb[0] == label_a and tb[1] == raw_a for tb in text_blocks[:n_text])
            is_b_extra = any(tb[0] == label_b and tb[1] == raw_b for tb in extra_table_blocks)
            if is_a_text and is_b_extra:
                matches.append((label_a, raw_a, label_b, raw_b, seq_keys))

    findings: list[Finding] = []
    seen_seqs: set[tuple[str, str, tuple[str, ...]]] = set()
    for label_a, raw_a, label_b, raw_b, seq_keys in matches:
        dedup_key = (label_a, label_b, seq_keys)
        if dedup_key in seen_seqs:
            continue
        seen_seqs.add(dedup_key)
        seq_str = ", ".join(seq_keys)
        findings.append(
            make_finding(
                rule_id="NUM-09",
                family=FamilyCode.NUM.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.EXPERIMENTAL.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=f"{pkg.manuscript_name} ({label_a} ↔ {label_b})",
                evidence=(
                    f"Secuencia numérica repetida ({len(seq_keys)} valores: [{seq_str}]) "
                    f"en dos bloques distintos. Fragmento A ({label_a}): '{_snippet(raw_a)}' | "
                    f"Fragmento B ({label_b}): '{_snippet(raw_b)}'."
                ),
                normalized_target=f"num09:{label_a}:{label_b}",
                evidence_fingerprint=f"num09:{seq_str}",
                human_review_required=True,
            )
        )
        if len(findings) >= max_findings:
            break

    return findings

