"""Familia 9 — Reproducibilidad del estudio, búsquedas PRISMA-S, datos FAIR, código y sandbox (REP-01..05)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

try:
    import resource
except ImportError:  # Windows / Pyodide WASM
    resource = None  # type: ignore[assignment]

from health_audit.checks.governance import is_rule_applicable
from health_audit.ingest.loader import LoadedPackage
from health_audit.ingest.security import EphemeralWorkspace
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


def validate_boolean_query(query: str) -> list[str]:
    """Valida determinísticamente la sintaxis booleana de una cadena de búsqueda PRISMA-S."""
    errors: list[str] = []
    s = query.strip()
    if not s:
        return ["Cadena booleana vacía."]

    # 1. Comillas balanceadas
    if s.count('"') % 2 != 0:
        errors.append("Comillas dobles desbalanceadas.")

    # 2. Paréntesis balanceados y sin grupos vacíos
    depth = 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                errors.append("Paréntesis de cierre ')' sin apertura previa.")
                break
    if depth > 0:
        errors.append(f"{depth} paréntesis de apertura '(' sin cerrar.")
    if re.search(r"\(\s*\)", s):
        errors.append("Grupo de paréntesis vacío '()'.")

    # 3. Operadores booleanos consecutivos o colgantes (fuera de comillas)
    unquoted = re.sub(r'"[^"]*"', ' "TERM" ', s)
    if re.search(r"\b(?:AND|OR)\s+(?:AND|OR)\b", unquoted):
        errors.append("Operadores booleanos consecutivos (ej. 'AND OR' o 'OR AND').")
    if re.search(r"\bNOT\s+(?:AND|OR)\b", unquoted):
        errors.append("Operador 'NOT' seguido directamente de 'AND'/'OR'.")
    if re.match(r"^\s*(?:AND|OR)\b", unquoted):
        errors.append("Operador booleano al inicio de la cadena.")
    if re.search(r"\b(?:AND|OR|NOT)\s*$", unquoted):
        errors.append("Operador booleano colgante al final de la cadena.")
    if re.search(r"\(\s*(?:AND|OR)\b", unquoted) or re.search(r"\b(?:AND|OR|NOT)\s*\)", unquoted):
        errors.append("Operador booleano colgante adyacente a paréntesis.")

    return errors


_BOOLEAN_EXTRACT_RE = re.compile(
    r"(?:search\s+string|boolean\s+(?:query|string)|cadena\s+de\s+b[uú]squeda|ecuaci[oó]n\s+de\s+b[uú]squeda)\s*[:=]\s*([^\n]{10,500})",
    re.IGNORECASE,
)

_INLINE_BOOLEAN_RE = re.compile(
    r"(\([^()\n]{2,120}\b(?:AND|OR)\b[^()\n]{2,120}\)[^\n]{0,200})"
)

_ABS_PATH_RE = re.compile(
    r"""(['"])((?:[A-Za-z]:\\(?:Users|Documents|Desktop)|/(?:Users|home)/[A-Za-z0-9._-]+/|~/Desktop/)[^'"]+)\1"""
)

_STOCHASTIC_CALL_RE = re.compile(
    r"\b(?:np\.random|numpy\.random|random\.(?:random|randint|choice|normal|uniform|sample)|rnorm|runif|rbinom|sample\()\b"
)
_SEED_SET_RE = re.compile(
    r"\b(?:np\.random\.seed|default_rng\(\s*\d+|random\.seed|set\.seed|random_state\s*=\s*\d+|torch\.manual_seed)\b"
)

_SANDBOX_WRAPPER_TEMPLATE = '''import builtins
import socket
import urllib.request

def _blocked_network(*args, **kwargs):
    raise PermissionError("Network access disabled in REP-05 sandbox")

socket.socket = _blocked_network
socket.create_connection = _blocked_network
urllib.request.urlopen = _blocked_network

import runpy
runpy.run_path({script_path!r}, run_name="__main__")
'''


def run_script_in_sandbox(
    script_path: Path,
    *,
    data_files: list[Path],
    timeout_seconds: int = 30,
    max_ram_mb: int = 512,
) -> tuple[bool, str]:
    """Ejecuta un script Python en subproceso acotado best-effort (REP-05).

    Aplica límites de CPU/RAM (RLIMIT), entorno mínimo, copias de datos en modo solo lectura (0400)
    y bloqueo en capa Python de socket/urllib. NO proporciona aislamiento a nivel de sistema operativo
    (namespaces/seccomp); para código no confiable se recomienda ejecutar dentro de un contenedor o VM.
    """
    with EphemeralWorkspace(prefix="rep05_sandbox_") as sb_dir:
        # Copiar datos en modo solo lectura (0o400)
        for df in data_files:
            if df.exists() and df.is_file():
                dest = sb_dir / df.name
                shutil.copy2(df, dest)
                os.chmod(dest, 0o400)

        target_copy = sb_dir / script_path.name
        shutil.copy2(script_path, target_copy)
        os.chmod(target_copy, 0o400)

        wrapper_path = sb_dir / "_rep05_runner.py"
        wrapper_path.write_text(
            _SANDBOX_WRAPPER_TEMPLATE.format(script_path=str(target_copy)),
            encoding="utf-8",
        )

        # Entorno mínimo sin credenciales ni proxies
        clean_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONHASHSEED": "0",
            "PYTHONUTF8": "1",
            "HOME": str(sb_dir),
            "TMPDIR": str(sb_dir),
            "OPENBLAS_NUM_THREADS": "1",
            "OMP_NUM_THREADS": "1",
        }

        ram_bytes = int(max_ram_mb) * 1024 * 1024

        def _set_limits() -> None:
            if resource is None:
                return
            # Limitar CPU
            try:
                resource.setrlimit(resource.RLIMIT_CPU, (timeout_seconds, timeout_seconds + 2))
            except (ValueError, OSError):
                pass
            # Limitar memoria virtual solo si es compatible con el runtime actual
            try:
                soft, hard = resource.getrlimit(resource.RLIMIT_AS)
                target = ram_bytes if hard == resource.RLIM_INFINITY else min(ram_bytes, hard)
                # Python + numpy/OpenBLAS puede mapear memoria virtual; usar RLIMIT_DATA/AS de forma segura
                if target >= 256 * 1024 * 1024:
                    resource.setrlimit(resource.RLIMIT_AS, (target, hard if hard != resource.RLIM_INFINITY else target))
            except (ValueError, OSError):
                pass

        try:
            proc = subprocess.run(
                [sys.executable, str(wrapper_path)],
                cwd=str(sb_dir),
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                preexec_fn=_set_limits if resource is not None else None,
                check=False,
            )
            if proc.returncode == 0:
                return True, (
                    f"Ejecución acotada best-effort exitosa (exit=0, timeout={timeout_seconds}s, "
                    f"RAM<={max_ram_mb}MB, red bloqueada en Python; sin aislamiento de SO)."
                )
            err_tail = (proc.stderr or proc.stdout or "").strip()[-240:]
            return False, f"Script finalizó con exit={proc.returncode} en ejecución acotada best-effort (REP-05): '{err_tail}'."
        except subprocess.TimeoutExpired:
            return False, f"Script excedió timeout máximo de {timeout_seconds}s en ejecución acotada REP-05."
        except Exception as exc:
            return False, f"Error lanzando ejecución acotada REP-05: {exc}"


def run_reproducibility_checks(
    *,
    pkg: LoadedPackage,
    anonymized_text: str,
    anonymized_sections: dict[str, str],
    design: str,
    config: dict[str, Any],
    run_sandbox: bool = False,
    profile: str = "desktop-full",
) -> tuple[list[Finding], list[str], list[str], list[str], list[RuleNotVerified]]:
    """Ejecuta REP-01..05 (PRISMA-S/booleanos, FAIR, scripts, permanencia/licencias y sandbox opt-in)."""
    findings: list[Finding] = []
    executed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    not_verified: list[RuleNotVerified] = []

    if pkg.is_scanned_pdf and not pkg.tabular_datasets and not pkg.scripts:
        for rid in ("REP-01", "REP-02", "REP-03", "REP-04", "REP-05"):
            not_verified.append(RuleNotVerified(rid, "PDF_SIN_CAPA_TEXTO_OCR_REQUERIDO", "Sin capa de texto extraíble."))
        return findings, executed, passed, not_applicable, not_verified

    body_text = "\n".join(v for k, v in anonymized_sections.items() if k != "references")

    # --- REP-01: PRISMA-S y sintaxis booleana ---
    app_rep01 = is_rule_applicable(design, "REP-01", config)
    if app_rep01 == "NA":
        not_applicable.append("REP-01")
    else:
        executed.append("REP-01")
        rep01_issue = False
        sev_rep01 = Severity.CRITICO.value if design == "RS_Metaanalisis" else Severity.ADVERTENCIA.value

        explicit_queries = [m.group(1).strip() for m in _BOOLEAN_EXTRACT_RE.finditer(body_text)]
        inline_queries = [m.group(1).strip() for m in _INLINE_BOOLEAN_RE.finditer(body_text)]
        all_queries = explicit_queries or inline_queries

        for q in all_queries:
            q_errors = validate_boolean_query(q)
            if q_errors:
                rep01_issue = True
                findings.append(
                    make_finding(
                        rule_id="REP-01",
                        family=FamilyCode.REP.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=sev_rep01,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence=f"Error de sintaxis booleana PRISMA-S ({'; '.join(q_errors)}) en cadena: '{q[:160]}'.",
                        normalized_target=f"rep01:boolean:{q[:40]}",
                        evidence_fingerprint=";".join(q_errors),
                    )
                )

        if design == "RS_Metaanalisis":
            has_dbs = bool(re.search(r"\b(?:PubMed|MEDLINE|Embase|Cochrane|Scopus|Web\s+of\s+Science|PsycINFO|LILACS)\b", body_text, re.IGNORECASE))
            has_search_date = bool(
                re.search(
                    r"\b(?:searched\s+(?:from|up\s+to|through|until|on)|up\s+to\s+(?:January|February|March|April|May|June|July|August|September|October|November|December|\d{4})|"
                    r"b[uú]squeda\s+(?:realizada|hasta|desde)|(?:19|20)\d{2}-\d{2}-\d{2})\b",
                    body_text,
                    re.IGNORECASE,
                )
            )
            missing_prismas = []
            if not has_dbs:
                missing_prismas.append("bases de datos consultadas")
            if not has_search_date:
                missing_prismas.append("fecha exacta de búsqueda")
            if not all_queries and not re.search(r"\b(?:search\s+strategy|estrategia\s+de\s+b[uú]squeda)\b", body_text, re.IGNORECASE):
                missing_prismas.append("cadena literal de búsqueda")
            if missing_prismas:
                rep01_issue = True
                findings.append(
                    make_finding(
                        rule_id="REP-01",
                        family=FamilyCode.REP.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=pkg.manuscript_name,
                        evidence=f"Elementos PRISMA-S ausentes en RS/Metaanálisis: {', '.join(missing_prismas)}.",
                        normalized_target=f"{pkg.manuscript_name}:prismas_missing",
                        evidence_fingerprint=",".join(missing_prismas),
                    )
                )

        if not rep01_issue:
            passed.append("REP-01")

    # --- REP-02..05: Datos FAIR, scripts, permanencia/licencias y sandbox opt-in ---
    app_rep_code = is_rule_applicable(design, "REP_CODE", config)
    if app_rep_code == "NA" and not pkg.tabular_datasets and not pkg.scripts:
        if profile == "pwa-core":
            not_applicable.extend(["REP-02", "REP-03", "REP-04"])
            not_verified.append(
                RuleNotVerified(
                    "REP-05",
                    "PWA_CORE_NO_SOPORTADO_USAR_DESKTOP",
                    "Ejecución aislada de scripts en sandbox (REP-05 / --run-sandbox) no está soportada en navegador (PWA-Core/WASM); use el ejecutable Desktop-Full.",
                )
            )
        else:
            not_applicable.extend(["REP-02", "REP-03", "REP-04", "REP-05"])
        return findings, executed, passed, not_applicable, not_verified

    supp_lower = [s.lower() for s in pkg.supplementary_files]

    # REP-02: Paquete de datos FAIR (crudos vs. resumidos, codebook y README)
    if not pkg.tabular_datasets:
        not_verified.append(
            RuleNotVerified("REP-02", "SIN_MICRODATOS_ADJUNTOS", "No se adjuntaron datasets suplementarios para evaluar paquete FAIR.")
        )
    else:
        executed.append("REP-02")
        rep02_issue = False
        has_readme = any("readme" in s for s in supp_lower)
        has_codebook = any(k in s for s in supp_lower for k in ("codebook", "dictionary", "diccionario", "schema", "metadata"))
        if not has_readme or not has_codebook:
            missing_fair = []
            if not has_readme:
                missing_fair.append("README")
            if not has_codebook:
                missing_fair.append("codebook/diccionario de variables")
            # Solo emitir si hay microdatos sin documentación FAIR
            rep02_issue = True
            findings.append(
                make_finding(
                    rule_id="REP-02",
                    family=FamilyCode.REP.value,
                    layer="Capas 1-2",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"Paquete de datos adjunto incompleto según criterios FAIR; ausente: {', '.join(missing_fair)}.",
                    normalized_target=f"{pkg.manuscript_name}:fair_missing",
                    evidence_fingerprint=",".join(missing_fair),
                )
            )
        # Verificar si solo se adjuntaron datos resumidos (mean/sd con < 5 filas)
        for ds in pkg.tabular_datasets:
            cols_l = {c.lower() for c in ds.columns}
            if len(ds.raw_rows) < 5 and ({"mean", "sd"} <= cols_l or {"media", "de"} <= cols_l):
                rep02_issue = True
                findings.append(
                    make_finding(
                        rule_id="REP-02",
                        family=FamilyCode.REP.value,
                        layer="Capas 1-2",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=ds.name,
                        evidence=f"Archivo '{ds.name}' contiene únicamente estadísticas resumidas ({len(ds.raw_rows)} filas) en lugar de microdatos crudos.",
                        normalized_target=f"rep02:summary_only:{ds.name}",
                        evidence_fingerprint=f"summary:{ds.name}",
                    )
                )
        if not rep02_issue:
            passed.append("REP-02")

    # REP-03: Scripts adjuntos (rutas absolutas, entorno congelado, semilla fija, UTF-8)
    if not pkg.scripts:
        not_verified.append(
            RuleNotVerified("REP-03", "SIN_SCRIPTS_ADJUNTOS", "No se adjuntaron scripts de análisis (.py/.R) para auditoría de reproducibilidad.")
        )
    else:
        executed.append("REP-03")
        rep03_issue = False
        has_env_file = any(
            Path(s).name.lower() in ("requirements.txt", "environment.yml", "environment.yaml", "pyproject.toml", "renv.lock", "pipfile.lock")
            for s in pkg.supplementary_files
        )
        if not has_env_file:
            rep03_issue = True
            findings.append(
                make_finding(
                    rule_id="REP-03",
                    family=FamilyCode.REP.value,
                    layer="Capas 1-2",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence="Scripts adjuntos sin archivo de entorno congelado (requirements.txt, environment.yml, pyproject.toml o renv.lock).",
                    normalized_target=f"{pkg.manuscript_name}:no_frozen_env",
                    evidence_fingerprint="missing_frozen_env",
                )
            )

        for script in pkg.scripts:
            abs_m = _ABS_PATH_RE.search(script.content)
            if abs_m:
                rep03_issue = True
                findings.append(
                    make_finding(
                        rule_id="REP-03",
                        family=FamilyCode.REP.value,
                        layer="Capas 1-2",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=script.name,
                        evidence=f"Ruta local absoluta codificada en script ('{abs_m.group(2)[:80]}'), impidiendo reproducción en otra máquina.",
                        normalized_target=f"rep03:abs_path:{script.name}",
                        evidence_fingerprint=abs_m.group(2)[:60],
                    )
                )
            if _STOCHASTIC_CALL_RE.search(script.content) and not _SEED_SET_RE.search(script.content):
                rep03_issue = True
                findings.append(
                    make_finding(
                        rule_id="REP-03",
                        family=FamilyCode.REP.value,
                        layer="Capas 1-2",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=script.name,
                        evidence="Script usa generadores aleatorios sin fijar semilla reproducible (np.random.seed / default_rng / set.seed).",
                        normalized_target=f"rep03:no_seed:{script.name}",
                        evidence_fingerprint=f"no_seed:{script.name}",
                    )
                )
            if script.language == "python" and re.search(r"\bopen\s*\([^)]+\)", script.content) and "utf-8" not in script.content.lower() and "utf8" not in script.content.lower():
                rep03_issue = True
                findings.append(
                    make_finding(
                        rule_id="REP-03",
                        family=FamilyCode.REP.value,
                        layer="Capas 1-2",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=script.name,
                        evidence="Script Python realiza lectura/escritura de archivos con open() sin especificar explícitamente encoding='utf-8'.",
                        normalized_target=f"rep03:no_utf8:{script.name}",
                        evidence_fingerprint=f"no_utf8:{script.name}",
                    )
                )
        if not rep03_issue:
            passed.append("REP-03")

    # REP-04: Permanencia (DOI en Zenodo/OSF/Figshare) y licencias compatibles
    executed.append("REP-04")
    rep04_issue = False
    has_mutable_git = bool(re.search(r"https?://(?:github|gitlab)\.com/[^\s)]+", body_text, re.IGNORECASE))
    has_archival_doi = bool(
        re.search(r"(?:10\.5281/zenodo|10\.17605/OSF|10\.6084/m9\.figshare|10\.5061/dryad|zenodo\.org|osf\.io)", body_text, re.IGNORECASE)
    )
    if has_mutable_git and not has_archival_doi:
        rep04_issue = True
        findings.append(
            make_finding(
                rule_id="REP-04",
                family=FamilyCode.REP.value,
                layer="Capas 2-3",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=pkg.manuscript_name,
                evidence="Repositorio de código mutable (GitHub/GitLab) citado sin archivo permanente con DOI (Zenodo/OSF/Figshare/Dryad).",
                normalized_target=f"{pkg.manuscript_name}:mutable_repo_no_doi",
                evidence_fingerprint="mutable_repo_no_doi",
            )
        )

    bad_nd_lic = re.search(r"\bCC[-\s]BY(?:[-\s]NC)?[-\s]ND\b", body_text, re.IGNORECASE)
    if bad_nd_lic:
        rep04_issue = True
        findings.append(
            make_finding(
                rule_id="REP-04",
                family=FamilyCode.REP.value,
                layer="Capas 2-3",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=pkg.manuscript_name,
                evidence=f"Licencia restrictiva sin derivados ('{bad_nd_lic.group(0)}') incompatible con reutilización científica reproducible.",
                normalized_target=f"{pkg.manuscript_name}:cc_by_nd",
                evidence_fingerprint=bad_nd_lic.group(0),
            )
        )
    cc_for_code = re.search(
        r"\b(?:code|script|software|c[oó]digo)\b[^\n.;]{0,50}\bCC[-\s]BY\b",
        body_text,
        re.IGNORECASE,
    )
    if cc_for_code:
        rep04_issue = True
        findings.append(
            make_finding(
                rule_id="REP-04",
                family=FamilyCode.REP.value,
                layer="Capas 2-3",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=pkg.manuscript_name,
                evidence=f"Licencia Creative Commons aplicada a software/código ('{cc_for_code.group(0)}'); se recomienda licencia de código (MIT/BSD/Apache/GPL).",
                normalized_target=f"{pkg.manuscript_name}:cc_for_code",
                evidence_fingerprint="cc_for_code",
            )
        )
    if not rep04_issue:
        passed.append("REP-04")

    # REP-05: Ejecución acotada best-effort estrictamente opt-in (--run-sandbox, sin aislamiento de SO)
    if profile == "pwa-core":
        not_verified.append(
            RuleNotVerified(
                "REP-05",
                "PWA_CORE_NO_SOPORTADO_USAR_DESKTOP",
                "Ejecución acotada best-effort de scripts (REP-05 / --run-sandbox) no está soportada en navegador (PWA-Core/WASM); use el ejecutable Desktop-Full.",
            )
        )
    elif not run_sandbox:
        not_verified.append(
            RuleNotVerified(
                "REP-05",
                "SANDBOX_OPT_IN_INACTIVO",
                "Ejecución acotada best-effort de scripts requiere --run-sandbox (desactivada por defecto; sin aislamiento de SO — usar contenedor/VM para código no confiable).",
            )
        )
    else:
        py_scripts = [s for s in pkg.scripts if s.language == "python"]
        if not py_scripts:
            not_verified.append(
                RuleNotVerified("REP-05", "SIN_SCRIPTS_PYTHON_ADJUNTOS", "No se adjuntaron scripts Python para ejecutar en sandbox.")
            )
        else:
            executed.append("REP-05")
            rep05_cfg = config.get("thresholds", {}).get("rep_05", {})
            sb_timeout = int(rep05_cfg.get("timeout_seconds", 30))
            sb_ram = int(rep05_cfg.get("max_ram_mb", 512))
            data_paths = [ds.path for ds in pkg.tabular_datasets]
            rep05_failed = False

            for script in py_scripts:
                ok, detail = run_script_in_sandbox(
                    script.path,
                    data_files=data_paths,
                    timeout_seconds=sb_timeout,
                    max_ram_mb=sb_ram,
                )
                if ok:
                    findings.append(
                        make_finding(
                            rule_id="REP-05",
                            family=FamilyCode.REP.value,
                            layer="Capa 2",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.INFORMATIVO.value,
                            pattern_class=PatternClass.NEUTRO_INFORMATIVO.value,
                            location=script.name,
                            evidence=detail,
                            normalized_target=f"rep05:ok:{script.name}",
                            evidence_fingerprint=f"ok:{script.name}",
                        )
                    )
                else:
                    rep05_failed = True
                    findings.append(
                        make_finding(
                            rule_id="REP-05",
                            family=FamilyCode.REP.value,
                            layer="Capa 2",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.ADVERTENCIA.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=script.name,
                            evidence=detail,
                            normalized_target=f"rep05:fail:{script.name}",
                            evidence_fingerprint=f"fail:{script.name}",
                        )
                    )
            if not rep05_failed:
                passed.append("REP-05")

    return findings, executed, passed, not_applicable, not_verified
