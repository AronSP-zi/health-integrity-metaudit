"""CLI determinística principal (`health-audit run` y `health-audit mail`) y orquestador del Bloque 1."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Callable

from health_audit import SPEC_VERSION, __version__
from health_audit.checks.appraisal import run_appraisal_prefill
from health_audit.checks.biomed import run_biomed_checks
from health_audit.checks.claims import run_claims_checks
from health_audit.checks.governance import run_governance_checks
from health_audit.checks.images import run_image_checks
from health_audit.checks.references import _load_retraction_snapshot, run_reference_checks
from health_audit.checks.reproducibility import run_reproducibility_checks
from health_audit.checks.statistics import run_statistical_checks
from health_audit.checks.tabular import run_tabular_checks
from health_audit.checks.writing import run_writing_checks
from health_audit.ingest.anonymizer import anonymize_manuscript, redact_pii_text
from health_audit.ingest.loader import PageText, load_package
from health_audit.ingest.oa_scraper import EthicalOAScraper, FetchedSource
from health_audit.ingest.security import (
    EphemeralWorkspace,
    HttpResponseData,
    SafeHttpClient,
    SecurityError,
    detect_evasion_signals,
)
from health_audit.manifest import (
    collect_environment_metadata,
    compute_resubmission_diff,
    compute_run_id,
    hash_input_files,
    load_catalog_manifest,
    load_config,
    verify_meta_04_inputs,
)
from health_audit.models import (
    AuditManifest,
    Certainty,
    FamilyCode,
    Finding,
    Maturity,
    PatternClass,
    ResubmissionDiff,
    RuleNotVerified,
    Severity,
    TRIAGE_EXIT_CODES,
    compute_triage,
    make_finding,
    reconcile_disjoint_rule_sets,
    sort_findings,
)
from health_audit.reporting.builder import write_audit_outputs
from health_audit.reporting.mailer import write_or_send_email


def run_audit(
    *,
    input_path: Path,
    out_dir: Path,
    online: bool = False,
    verify_citations_fulltext: bool = False,
    trace_zombie_lineage: bool = False,
    enable_heuristics: bool = False,
    run_sandbox: bool = False,
    appraisal_scale: str = "auto",
    lang: str = "auto",
    config_path: Path | None = None,
    previous_manifest_path: Path | None = None,
    fixed_timestamp: str | None = None,
    generate_email_draft: bool = True,
    max_size_mb: int = 50,
    max_source_mb: int = 20,
    timeout: int = 10,
    prefer_pypdf: bool = False,
    profile: str = "desktop-full",
    rw_index_path: Path | None = None,
    http_transport: Callable[[str, dict[str, str], int], HttpResponseData] | None = None,
    dns_resolver: Callable[[str], list[str]] | None = None,
    prefetched_oa_sources: dict[str, FetchedSource] | None = None,
) -> tuple[AuditManifest, Path]:
    """Ejecuta la auditoría completa (Bloques 1, 2 y 3) y retorna (AuditManifest, ruta_salida)."""
    if profile == "pwa-core":
        online = False
        verify_citations_fulltext = False
        trace_zombie_lineage = False
        run_sandbox = False
        prefer_pypdf = True

    if verify_citations_fulltext and not online:
        raise ValueError("--verify-citations-fulltext requiere --online.")

    config, config_sha256 = load_config(config_path)
    catalog_versions, catalog_manifest_sha256 = load_catalog_manifest()

    active_rw_index_path: Path | None = (
        rw_index_path if (rw_index_path is not None and rw_index_path.is_file()) else None
    )
    rw_index_sha256 = ""
    if active_rw_index_path is not None:
        rw_index_sha256 = hashlib.sha256(active_rw_index_path.read_bytes()).hexdigest()
        _, _, rw_ext_meta = _load_retraction_snapshot(rw_index_path=active_rw_index_path)
        updated_catalogs: list[dict[str, Any]] = []
        replaced_rw = False
        for item in catalog_versions:
            if item.get("name") == "retraction_watch_snapshot":
                updated_item = dict(item)
                updated_item.update(
                    {
                        "file": active_rw_index_path.name,
                        "version": rw_ext_meta.get("version") or "external",
                        "scope": rw_ext_meta.get("scope") or "full-retraction-watch-index",
                        "snapshot_date": rw_ext_meta.get("snapshot_date") or "",
                        "record_count": int(rw_ext_meta.get("unique_dois") or 0),
                        "sha256": rw_index_sha256,
                        "sha256_verified": True,
                    }
                )
                updated_catalogs.append(updated_item)
                replaced_rw = True
            else:
                updated_catalogs.append(item)
        if not replaced_rw:
            updated_catalogs.append(
                {
                    "name": "retraction_watch_snapshot",
                    "file": active_rw_index_path.name,
                    "version": rw_ext_meta.get("version") or "external",
                    "scope": rw_ext_meta.get("scope") or "full-retraction-watch-index",
                    "snapshot_date": rw_ext_meta.get("snapshot_date") or "",
                    "record_count": int(rw_ext_meta.get("unique_dois") or 0),
                    "sha256": rw_index_sha256,
                    "sha256_verified": True,
                }
            )
        catalog_versions = updated_catalogs

    mode = "pwa-core" if profile == "pwa-core" else ("online" if online else "offline")
    flags: dict[str, Any] = {
        "profile": profile,
        "verify_citations_fulltext": verify_citations_fulltext,
        "trace_zombie_lineage": trace_zombie_lineage,
        "enable_heuristics": enable_heuristics,
        "run_sandbox": run_sandbox,
        "appraisal_scale": appraisal_scale,
        "lang": lang,
        "max_size_mb": max_size_mb,
        "max_source_mb": max_source_mb,
    }
    if rw_index_sha256:
        flags["rw_index_sha256"] = rw_index_sha256

    net_cfg = config.get("network", {})
    http_client = SafeHttpClient(
        online=online,
        tier1_allowlist=list(net_cfg.get("tier1_allowlist", [])),
        timeout=timeout,
        max_retries=int(net_cfg.get("max_retries", 2)),
        retry_backoff=list(net_cfg.get("retry_backoff_seconds", [1, 2])),
        max_redirects=int(net_cfg.get("max_redirects", 5)),
        circuit_breaker_threshold=int(net_cfg.get("circuit_breaker_threshold", 3)),
        resolver=dns_resolver,
        transport=http_transport,
    )

    workspace = EphemeralWorkspace()
    with workspace as tmp_dir:
        pkg = load_package(
            input_path,
            config=config,
            forced_lang=lang,
            max_size_mb=max_size_mb,
            prefer_pypdf=prefer_pypdf,
        )
        pre_hashes = hash_input_files(input_path, pkg.all_input_files)

        run_id = compute_run_id(
            input_hashes=pre_hashes,
            app_version=__version__,
            config_sha256=config_sha256,
            catalog_manifest_sha256=catalog_manifest_sha256,
            mode=mode,
            flags=flags,
        )

        # SEC-01 y SEC-04 sobre documento cargado (SEC-02, SEC-03 y SEC-05 se registran solo al verificarse)
        all_findings: list[Finding] = []
        rules_executed: list[str] = ["SEC-01", "SEC-04"]
        rules_passed: list[str] = []
        rules_not_applicable: list[str] = []
        rules_not_verified: list[RuleNotVerified] = []

        sec_findings = detect_evasion_signals(
            full_text=pkg.full_text,
            hidden_text_spans=pkg.hidden_text_spans,
            pdf_active_tokens=pkg.pdf_active_tokens,
            vba_macros=pkg.vba_macros,
            source_name=pkg.manuscript_name,
        )
        all_findings.extend(sec_findings)
        if not any(f.rule_id == "SEC-01" for f in sec_findings):
            rules_passed.append("SEC-01")
        if not any(f.rule_id == "SEC-04" for f in sec_findings):
            rules_passed.append("SEC-04")

        # ING-02: Anonimización previa y carril aislado
        first_page_text = pkg.pages[0].text if pkg.pages else ""
        anon = anonymize_manuscript(pkg.full_text, pkg.sections, first_page_text=first_page_text)

        # Familia 1: Gobernanza (ING-01..11)
        design, ing_findings, ing_exec, ing_pass, ing_na, ing_nv = run_governance_checks(
            pkg=pkg,
            anonymized_text=anon.anonymized_text,
            anonymized_sections=anon.anonymized_sections,
            identity_lane=anon.identity_lane,
            redactions_count=anon.redactions_count,
            config=config,
            http_client=http_client,
        )
        all_findings.extend(ing_findings)
        rules_executed.extend(ing_exec)
        rules_passed.extend(ing_pass)
        rules_not_applicable.extend(ing_na)
        rules_not_verified.extend(ing_nv)

        # Pre-ficha asistida de evaluación crítica (carga diferida por diseño; texto de páginas redactado de PII)
        anon_pages = [
            PageText(
                page_number=p.page_number,
                text=redact_pii_text(p.text, redact_affiliations=False)[0],
            )
            for p in pkg.pages
        ]
        appraisal_results = (
            []
            if pkg.is_scanned_pdf
            else run_appraisal_prefill(
                pages=anon_pages,
                design=design,
                appraisal_scale=appraisal_scale,
                config=config,
            )
        )

        # Familia 2: Forense de imágenes y figuras (IMG-01..07)
        img_findings, img_exec, img_pass, img_na, img_nv = run_image_checks(
            pkg=pkg,
            anonymized_text=anon.anonymized_text,
            design=design,
            config=config,
            profile=profile,
            prefer_pypdf=prefer_pypdf,
        )
        all_findings.extend(img_findings)
        rules_executed.extend(img_exec)
        rules_passed.extend(img_pass)
        rules_not_applicable.extend(img_na)
        rules_not_verified.extend(img_nv)

        # Familia 3: Integridad biomédica de laboratorio (BIO-01..02)
        bio_findings, bio_exec, bio_pass, bio_na, bio_nv = run_biomed_checks(
            pkg=pkg,
            anonymized_text=anon.anonymized_text,
            anonymized_sections=anon.anonymized_sections,
            design=design,
            config=config,
        )
        all_findings.extend(bio_findings)
        rules_executed.extend(bio_exec)
        rules_passed.extend(bio_pass)
        rules_not_applicable.extend(bio_na)
        rules_not_verified.extend(bio_nv)

        # Familia 6: Referencias y artículos zombies (REF-01..03, REF-02c opt-in)
        ref_findings, ref_exec, ref_pass, ref_na, ref_nv = run_reference_checks(
            pkg=pkg,
            anonymized_text=anon.anonymized_text,
            anonymized_sections=anon.anonymized_sections,
            identity_lane=anon.identity_lane,
            config=config,
            http_client=http_client,
            rw_index_path=active_rw_index_path,
            trace_zombie_lineage=trace_zombie_lineage,
            fixed_timestamp=fixed_timestamp,
        )
        all_findings.extend(ref_findings)
        rules_executed.extend(ref_exec)
        rules_passed.extend(ref_pass)
        rules_not_applicable.extend(ref_na)
        rules_not_verified.extend(ref_nv)

        # Familia 4: Estadística, psicometría y síntesis (NUM-01..08, PSI-01, SYN-01..02)
        stat_findings, stat_exec, stat_pass, stat_na, stat_nv = run_statistical_checks(
            pkg=pkg,
            anonymized_text=anon.anonymized_text,
            anonymized_sections=anon.anonymized_sections,
            design=design,
            config=config,
        )
        all_findings.extend(stat_findings)
        rules_executed.extend(stat_exec)
        rules_passed.extend(stat_pass)
        rules_not_applicable.extend(stat_na)
        rules_not_verified.extend(stat_nv)

        # Familia 5: Tablas, microdatos y simulación encubierta (TAB-01..05a/b/c)
        tab_findings, tab_exec, tab_pass, tab_na, tab_nv = run_tabular_checks(
            pkg=pkg,
            anonymized_text=anon.anonymized_text,
            design=design,
            config=config,
        )
        all_findings.extend(tab_findings)
        rules_executed.extend(tab_exec)
        rules_passed.extend(tab_pass)
        rules_not_applicable.extend(tab_na)
        rules_not_verified.extend(tab_nv)

        # Familia 7: Afirmaciones, verificación OA (HTML/XML/PDF) y engaño in silico (CLM-01..06)
        oa_scraper = (
            EthicalOAScraper(
                http_client=http_client,
                tmp_dir=tmp_dir,
                max_source_mb=max_source_mb,
                max_rps_per_host=float(net_cfg.get("scraper_max_rps_per_host", 1.0)),
            )
            if (verify_citations_fulltext and online)
            else None
        )
        clm_findings, clm_exec, clm_pass, clm_na, clm_nv = run_claims_checks(
            pkg=pkg,
            anonymized_text=anon.anonymized_text,
            anonymized_sections=anon.anonymized_sections,
            design=design,
            config=config,
            verify_citations_fulltext=verify_citations_fulltext,
            enable_heuristics=enable_heuristics,
            oa_scraper=oa_scraper,
            prefetched_sources=prefetched_oa_sources,
            profile=profile,
        )
        all_findings.extend(clm_findings)
        rules_executed.extend(clm_exec)
        rules_passed.extend(clm_pass)
        rules_not_applicable.extend(clm_na)
        rules_not_verified.extend(clm_nv)

        # Familia 8: Redacción científica y huella de paper mills (RED-01..04)
        red_findings, red_exec, red_pass, red_na, red_nv = run_writing_checks(
            pkg=pkg,
            anonymized_text=anon.anonymized_text,
            anonymized_sections=anon.anonymized_sections,
            design=design,
            config=config,
        )
        all_findings.extend(red_findings)
        rules_executed.extend(red_exec)
        rules_passed.extend(red_pass)
        rules_not_applicable.extend(red_na)
        rules_not_verified.extend(red_nv)

        # Familia 9: Reproducibilidad, PRISMA-S, FAIR, código y sandbox opt-in (REP-01..05)
        rep_findings, rep_exec, rep_pass, rep_na, rep_nv = run_reproducibility_checks(
            pkg=pkg,
            anonymized_text=anon.anonymized_text,
            anonymized_sections=anon.anonymized_sections,
            design=design,
            config=config,
            run_sandbox=run_sandbox,
            profile=profile,
        )
        all_findings.extend(rep_findings)
        rules_executed.extend(rep_exec)
        rules_passed.extend(rep_pass)
        rules_not_applicable.extend(rep_na)
        rules_not_verified.extend(rep_nv)

        # META-04: Verificar inmutabilidad de archivos de entrada
        inputs_unchanged, post_hashes = verify_meta_04_inputs(pre_hashes, input_path, pkg.all_input_files)
        rules_executed.extend(["META-01", "META-02", "META-03", "META-04"])
        if inputs_unchanged:
            rules_passed.extend(["META-01", "META-02", "META-03", "META-04"])

    # SEC-03: Verificar efectivamente que el directorio temporal 0700 fue creado y eliminado al salir del contexto
    if workspace.created_0700 and workspace.cleaned_up and workspace.path is not None and not workspace.path.exists():
        rules_executed.append("SEC-03")
        rules_passed.append("SEC-03")
    else:
        rules_not_verified.append(
            RuleNotVerified(
                "SEC-03",
                "WORKSPACE_EFIMERO_NO_VERIFICADO",
                "No se pudo verificar el ciclo completo de creación 0700 y limpieza del directorio temporal.",
            )
        )

    # SEC-02: Registrar solo si la política de egreso se ejerció/verificó efectivamente
    if not online:
        if not http_client.online and len(http_client.endpoints_queried) == 0:
            rules_executed.append("SEC-02")
            rules_passed.append("SEC-02")
    else:
        if http_client.egress_checks_count > 0:
            rules_executed.append("SEC-02")
            rules_passed.append("SEC-02")
        else:
            rules_not_verified.append(
                RuleNotVerified(
                    "SEC-02",
                    "SIN_CONSULTAS_HTTP_EXTERNAS",
                    "Modo --online activo, pero no se ejecutaron consultas HTTP externas en esta auditoría.",
                )
            )

    ordered_findings = sort_findings(all_findings)
    clean_executed, clean_passed, clean_na, clean_nv = reconcile_disjoint_rule_sets(
        findings=ordered_findings,
        rules_executed=rules_executed,
        rules_passed=rules_passed,
        rules_not_applicable=rules_not_applicable,
        rules_not_verified=rules_not_verified,
    )

    triage = compute_triage(ordered_findings)
    exit_code = TRIAGE_EXIT_CODES[triage]

    counts_sev = {
        Severity.CRITICO.value: sum(1 for f in ordered_findings if f.severity == Severity.CRITICO.value),
        Severity.ADVERTENCIA.value: sum(1 for f in ordered_findings if f.severity == Severity.ADVERTENCIA.value),
        Severity.INFORMATIVO.value: sum(1 for f in ordered_findings if f.severity == Severity.INFORMATIVO.value),
    }
    counts_pat = {
        p.value: sum(1 for f in ordered_findings if f.pattern_class == p.value)
        for p in PatternClass
    }

    manifest = AuditManifest(
        run_id=run_id,
        spec_version=SPEC_VERSION,
        app_version=__version__,
        mode=mode,
        detected_design=design,
        detected_language=pkg.language,
        triage_level=triage,
        exit_code=exit_code,
        environment=collect_environment_metadata(fixed_timestamp=fixed_timestamp),
        config_sha256=config_sha256,
        catalog_manifest_sha256=catalog_manifest_sha256,
        catalog_versions=catalog_versions,
        endpoints_queried=sorted(http_client.endpoints_queried),
        input_files_sha256_pre=pre_hashes,
        input_files_sha256_post=post_hashes,
        meta_04_inputs_unchanged=inputs_unchanged,
        output_files_sha256={},
        rules_executed=clean_executed,
        rules_passed=clean_passed,
        rules_not_applicable=clean_na,
        rules_not_verified=[
            nv.to_dict()
            for nv in sorted(
                clean_nv,
                key=lambda x: (x.rule_id, x.reason_code, x.detail),
            )
        ],
        appraisal_prefill=[s.to_dict() for s in appraisal_results],
        counts_by_severity=counts_sev,
        counts_by_pattern_class=counts_pat,
        findings=[f.to_dict() for f in ordered_findings],
    )

    # META-05: Resubmission diff si se provee --previous-manifest
    diff: ResubmissionDiff | None = None
    if previous_manifest_path is not None:
        prev_data = json.loads(previous_manifest_path.read_text(encoding="utf-8"))
        diff = compute_resubmission_diff(prev_data, manifest.to_dict())
        manifest.rules_executed = sorted(set(manifest.rules_executed + ["META-05"]))
        manifest.rules_passed = sorted(set(manifest.rules_passed + ["META-05"]))

    # SEC-05 se verifica y registra dentro de write_audit_outputs tras renderizar reporte_autor.html
    run_dir = write_audit_outputs(out_root=out_dir, manifest=manifest, diff=diff)

    if generate_email_draft:
        write_or_send_email(manifest_dict=manifest.to_dict(), out_dir=run_dir, send=False)

    return manifest, run_dir


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="health-audit",
        description="Health Integrity Metaudit — Filtro determinístico de integridad científica.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__} (spec {SPEC_VERSION})")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcomando `run`
    p_run = subparsers.add_parser("run", help="Ejecuta la auditoría pre-revisión por pares.")
    p_run.add_argument("--input", required=True, type=Path, help="Archivo o carpeta de entrada.")
    p_run.add_argument("--out", required=True, type=Path, help="Directorio de salida.")

    net_group = p_run.add_mutually_exclusive_group()
    net_group.add_argument("--offline", action="store_true", default=True, help="Modo offline por defecto (SEC-02).")
    net_group.add_argument("--online", action="store_true", default=False, help="Habilita APIs académicas allowlist Nivel 1.")

    p_run.add_argument("--verify-citations-fulltext", action="store_true", default=False, help="Scraping ético OA (requiere --online).")
    p_run.add_argument(
        "--trace-zombie-lineage",
        action="store_true",
        default=False,
        help="Rastreo opt-in de contaminación bibliográfica de segundo grado A->B->R (REF-02c; requiere --online).",
    )
    p_run.add_argument("--enable-heuristics", action="store_true", default=False, help="Activa reglas heurísticas opcionales (META-02).")
    p_run.add_argument(
        "--run-sandbox",
        action="store_true",
        default=False,
        help="Ejecución acotada best-effort opt-in sin aislamiento de SO; use contenedor/VM para código no confiable (REP-05).",
    )
    p_run.add_argument(
        "--appraisal-scale",
        choices=["auto", "jbi", "mqs", "rob2", "amstar2", "nos", "sanra", "care", "agree2", "none"],
        default="auto",
        help="Escala de pre-ficha de evaluación crítica (por defecto: auto según ING-01).",
    )
    p_run.add_argument("--lang", choices=["es", "en", "auto"], default="auto", help="Idioma del manuscrito.")
    p_run.add_argument("--config", type=Path, default=None, help="Ruta a archivo thresholds.yaml personalizado.")
    p_run.add_argument(
        "--rw-index",
        type=Path,
        default=None,
        help="Ruta opcional a un índice ampliado de Retraction Watch (.json o .json.gz); si no existe usa la semilla local.",
    )
    p_run.add_argument("--previous-manifest", type=Path, default=None, help="Manifiesto anterior para diff v1->v2 (META-05).")
    p_run.add_argument("--fixed-timestamp", type=str, default=None, help="Timestamp UTC fijo para pruebas determinísticas.")
    p_run.add_argument("--generate-email-draft", action="store_true", default=True, help="Genera email_draft.txt en modo dry-run.")
    p_run.add_argument("--no-email-draft", dest="generate_email_draft", action="store_false", help="Omite generación de email_draft.txt.")
    p_run.add_argument("--max-size-mb", type=int, default=50, help="Tamaño máximo total de entrada en MB.")
    p_run.add_argument("--max-source-mb", type=int, default=20, help="Tamaño máximo por fuente OA descargada en MB.")
    p_run.add_argument("--timeout", type=int, default=10, help="Timeout HTTP por petición en segundos.")

    # Subcomando `mail`
    p_mail = subparsers.add_parser("mail", help="Genera borrador de correo o envía por SMTP opt-in.")
    p_mail.add_argument("--manifest", required=True, type=Path, help="Ruta a audit_manifest.json.")
    p_mail.add_argument("--out", required=True, type=Path, help="Directorio donde guardar email_draft.txt.")
    mail_mode = p_mail.add_mutually_exclusive_group()
    mail_mode.add_argument("--dry-run", action="store_true", default=True, help="Solo genera email_draft.txt (por defecto).")
    mail_mode.add_argument("--send", action="store_true", default=False, help="Envía correo real vía SMTP usando variables de entorno.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "run":
            manifest, run_dir = run_audit(
                input_path=args.input,
                out_dir=args.out,
                online=bool(args.online),
                verify_citations_fulltext=bool(args.verify_citations_fulltext),
                trace_zombie_lineage=bool(args.trace_zombie_lineage),
                enable_heuristics=bool(args.enable_heuristics),
                run_sandbox=bool(args.run_sandbox),
                appraisal_scale=args.appraisal_scale,
                lang=args.lang,
                config_path=args.config,
                rw_index_path=args.rw_index,
                previous_manifest_path=args.previous_manifest,
                fixed_timestamp=args.fixed_timestamp,
                generate_email_draft=bool(args.generate_email_draft),
                max_size_mb=args.max_size_mb,
                max_source_mb=args.max_source_mb,
                timeout=args.timeout,
            )
            print(
                f"[health-audit] run_id={manifest.run_id} design={manifest.detected_design} "
                f"triage={manifest.triage_level} out={run_dir}"
            )
            return manifest.exit_code

        if args.command == "mail":
            manifest_data = json.loads(args.manifest.read_text(encoding="utf-8"))
            draft_path = write_or_send_email(
                manifest_dict=manifest_data,
                out_dir=args.out,
                send=bool(args.send),
            )
            print(f"[health-audit mail] mode={'send' if args.send else 'dry-run'} draft={draft_path}")
            return 0

        return 1
    except (SecurityError, FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"[health-audit ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
