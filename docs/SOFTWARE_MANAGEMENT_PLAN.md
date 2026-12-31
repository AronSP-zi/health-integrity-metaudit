# Plan de Gestión de Software (SMP) — Health Integrity Metaudit

## 1. Identificación y gobernanza
- **Nombre:** `health-integrity-metaudit` (paquete Python `health_audit`, CLI `health-audit`).
- **Versión actual (Bloque 1):** `0.2.0` (basado en `specs/00_MASTER_SPEC.md` `v1.6.0`).
- **Autor responsable:** Aron Benjamín Salinas Pérez (`ORCID: 0009-0004-7046-5564`).
- **Licenciamiento dual:** Código y pruebas bajo `MIT` ("AS IS"); especificaciones, documentación y plantillas YAML bajo `CC-BY 4.0`.

## 2. Arquitectura, determinismo y trazabilidad
- **Fuente única de verdad:** Toda modificación de reglas, umbrales o taxonomía debe reflejarse primero en `specs/00_MASTER_SPEC.md` y `src/health_audit/config/default_thresholds.yaml`.
- **Determinismo estricto (`META-01`, `META-02`):** Prohibición total de generadores aleatorios (`random`, `uuid4`, `np.random`), ordenamiento determinístico de todas las colecciones y recorridos de archivos, y cálculo reproducible de `run_id` (incluyendo `config_sha256` y `catalog_manifest_sha256`) y `finding_id` canónico.
- **Diagnóstico sin reparación (`META-04`):** Los archivos de entrada se tratan en modo solo lectura y sus hashes SHA-256 se verifican pre y post ejecución.

## 3. Control de calidad, madurez y ciclo de releases
- **Validación automatizada:** Cada cambio debe aprobar `pytest -v`, incluyendo `test_determinism.py` (verificación AST + igualdad byte a byte) y `test_security.py`.
- **Promoción de madurez (`EXPERIMENTAL` → `STABLE`):** Requiere alcanzar precisión >= 95 % y 0 % de falsos `CRITICO` en el benchmark *Gold Standard* (`tests/benchmark_gold_standard/`).
- **Archivado y distribución ($0):** Versionado semántico (SemVer), etiquetas Git firmadas, archivado permanente en Zenodo (`CITATION.cff`, `.zenodo.json`), ejecutables en GitHub Releases con checksums SHA-256 y PWA estática en GitHub Pages.
