# Health Integrity Metaudit (`v1.0.0`)

[![CI](https://github.com/AronSP-zi/health-integrity-metaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/AronSP-zi/health-integrity-metaudit/actions/workflows/ci.yml)
[![PWA Web](https://img.shields.io/badge/App_Web-Activa_en_GitHub_Pages-0f766e?logo=googlechrome&logoColor=white)](https://aronsp-zi.github.io/health-integrity-metaudit/)
[![Estado](https://img.shields.io/badge/Estado-Beta-d97706)](pyproject.toml)
[![Licencia](https://img.shields.io/badge/Licencia-MIT_%2F_CC--BY_4.0-2563eb)](LICENSE)

Filtro automatizado, gratuito, determinístico y reproducible de integridad científica y reproducibilidad pre-revisión por pares (*pre-peer-review desk-check*) para manuscritos en ciencias de la salud, basado en [specs/00_MASTER_SPEC.md](specs/00_MASTER_SPEC.md) (`v1.6.0`).

---

## Usar ahora sin instalar nada (en 1 clic)

[![Abrir aplicación web ahora (1 clic — sin instalar)](https://img.shields.io/badge/ABRIR_APLICACI%C3%93N_WEB_AHORA-1_clic_%C2%B7_sin_instalar_%C2%B7_gratis-0f766e?style=for-the-badge&logo=googlechrome&logoColor=white)](https://aronsp-zi.github.io/health-integrity-metaudit/)

> Enlace directo: **https://aronsp-zi.github.io/health-integrity-metaudit/** *(no necesitas instalar programas, crear cuentas ni saber usar GitHub)*.

1. **Abre el enlace** desde tu computador o celular.
2. **Selecciona tu manuscrito** (`.pdf`, `.docx`, `.md` o `.txt`, y opcionalmente tablas `.csv`). Tu archivo **nunca se sube a ningún servidor**: se analiza íntegramente dentro de tu propio navegador *(la página solo descarga el motor Pyodide/WASM desde CDN para ejecutarse localmente)*.
3. **Revisa o descarga el informe** con evidencia literal de cada hallazgo (`reporte_autor.html` + `audit_manifest.json`) y copia en un clic la cita para la sección de *Métodos*.

| Modalidad | ¿Para quién es? | ¿Qué incluye? |
| :--- | :--- | :--- |
| **Versión Web (1 clic, sin instalar)** | Investigadores, editores y revisores que desean una revisión rápida desde el navegador | Estadística (`GRIM`, `GRIMMER`, `statcheck`, IC 95 %), tablas/microdatos, gobernanza ética/PII/ORCID, líneas celulares ICLAC v14, referencias offline, redacción y pre-ficha crítica. **Zero-upload** en el navegador. |
| **Versión Escritorio / CLI (completa)** | Equipos editoriales, revisores técnicos o auditorías por lote | Todo lo de la versión web **más** forense visual con OpenCV (`IMG-02/03/07`: espejo H/V, rotación, zoom, *copy-move* y empalmes de blots), verificación `--online` de DOIs/retractaciones en Crossref/OpenAlex, contraste cita–fuente OA (`--verify-citations-fulltext`) y ejecución acotada *best-effort* (`--run-sandbox`). |

> **Aviso legal:** Esta herramienta se distribuye *"tal cual"* (*AS IS*) bajo licenciamiento dual (`MIT` para código y pruebas; `CC-BY 4.0` para especificaciones, catálogos y documentación). No sustituye el criterio humano ni constituye una acusación legal de mala conducta científica. Ver [DISCLAIMER.md](DISCLAIMER.md).

## Detalle técnico de los dos perfiles de distribución ($0)

| Perfil | Entorno | Capacidades | Reglas exclusivas / notas |
| :--- | :--- | :--- | :--- |
| **`Desktop-Full`** | Ejecutables nativos PyInstaller (Windows, macOS, Linux) o CLI Python local | Suite completa de 9 familias + `SEC-01..05` + `META-01..05`, `PyMuPDF`, OpenCV ORB/RANSAC (`seed=0`), scraping OA ético (`--verify-citations-fulltext`) y ejecución acotada *best-effort* opt-in (`--run-sandbox`) | Descarga desde GitHub Releases con verificación `SHA256SUMS.txt` |
| **`PWA-Core`** | Navegador móvil o escritorio (`web_pwa/` en GitHub Pages) vía Pyodide/WASM | Descarga el runtime Pyodide/WASM desde CDN y el wheel desde GitHub Pages al abrir la página, pero procesa el manuscrito **100 % localmente en el navegador** (**zero-upload**: el archivo nunca se sube a ningún servidor). Incluye parser puro Python (`pypdf`), `GRIM`/`GRIMMER`/`statcheck`, tablas, referencias offline, `IMG-01/04/05/06`, `BIO`, `RED`, `REP-01..04`, previsualización en `<iframe sandbox="">` y copia en 1 clic de la cita para *Métodos* | Marca explícitamente en `rules_not_verified` las reglas no soportadas en navegador (`IMG-02/03/07`, `--verify-citations-fulltext`, `REP-05`) indicando usar `Desktop-Full` |

## Instalación (`Desktop-Full`)

```bash
# Instalación completa de escritorio + desarrollo
pip install -e ".[desktop,dev]"

# Verificar versión
health-audit --version
```

## Uso rápido (CLI)

```bash
# Modo offline (por defecto, cero conexiones salientes)
health-audit run --input manuscrito.pdf --out audit_output/

# Modo online (API allowlist Nivel 1: Crossref, OpenAlex, DataCite, ORCID, OpenLibrary)
health-audit run --input carpeta_envio/ --out audit_output/ --online

# Verificación ética cita–fuente OA en texto completo HTML/XML/PDF (requiere --online)
health-audit run --input carpeta_envio/ --out audit_output/ --online --verify-citations-fulltext

# Rastreo opt-in de linaje zombie de segundo grado Manuscrito -> B -> R (REF-02c; requiere --online)
health-audit run --input carpeta_envio/ --out audit_output/ --online --trace-zombie-lineage --rw-index rw_index.json.gz

# Activar reglas heurísticas opcionales (META-02) o ejecución acotada best-effort opt-in (REP-05)
health-audit run --input carpeta_envio/ --out audit_output/ --enable-heuristics --run-sandbox

# Comparación entre reenvíos v1 -> v2 (META-05)
health-audit run --input envio_v2/ --out audit_output/ --previous-manifest audit_output/<run_id_v1>/audit_manifest.json

# Borrador de correo al autor (siempre --dry-run por defecto)
health-audit mail --manifest audit_output/<run_id>/audit_manifest.json --out audit_output/<run_id>/
```

> **Nota de seguridad sobre `--run-sandbox` (`REP-05`):** La ejecución de scripts adjuntos es estrictamente *opt-in* y opera como ejecución acotada ***best-effort*** en subproceso (límites `RLIMIT_CPU`/`RLIMIT_AS`, copias de datos en solo lectura `0400`, entorno limpio y bloqueo en capa Python de `socket`/`urllib`). **No ofrece aislamiento a nivel de sistema operativo**: para ejecutar código de terceros no confiable, usa el [`Dockerfile`](Dockerfile) no-root (`auditor`) con aislamiento real de red y sistema de archivos:
>
> ```bash
> docker build -t health-integrity-metaudit .
> docker run --rm --network=none --read-only \
>   --tmpfs /tmp:rw,noexec,nosuid,size=256m \
>   --cap-drop=ALL --security-opt=no-new-privileges:true \
>   --pids-limit=128 --memory=1g --cpus=1 \
>   -v "$(pwd)/envio:/input:ro" -v "$(pwd)/audit_output:/output:rw" \
>   health-integrity-metaudit run --input /input --out /output --offline --run-sandbox
> ```

### Códigos de salida
- `0`: `LIMPIO_O_MENOR`
- `2`: `REVISION_METODOLOGICA_REQUERIDA`
- `3`: `ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD`
- `1`: Error técnico de ejecución o bloqueo de seguridad (`SEC-04`)

## Cobertura funcional (`v1.0.0`, estado Beta)
- **Núcleo determinístico y trazabilidad (`META-01..05`):** `run_id` y `finding_id` canónicos, verificación `META-04` (SHA-256 pre/post inmutable), `resubmission_diff.json` (`META-05`), invariante estricta de conjuntos disjuntos de reglas, `audit_manifest.json` y `reporte_autor.html` autocontenido con escape anti-XSS y CSP `default-src 'none'`.
- **Ingesta endurecida y ciberseguridad (`SEC-01..05`):** Adaptador PDF (`PyMuPDF` + fallback puro Python `pypdf`), DOCX con `defusedxml`, soporte español/inglés, normalización decimal `,`/`.`, detección de PDFs escaneados, anti-XXE, anti-*zip bomb* verificando bytes descomprimidos reales por chunks, anti-*path traversal*, detección de `/JavaScript`/`/OpenAction` malicioso/`vbaProject.bin`, anti-*CSV formula injection*, egreso Nivel 1/Nivel 2 sin proxies de entorno (`trust_env=False`) con anti-SSRF por salto de redirección (`ipaddress.is_global`) y limpieza verificada de temporales `0700`.
- **Gobernanza e identidad (`ING-01..11`):** Clasificación de 8 diseños (incl. `Reporte_de_caso` y `Guia_clinica_consenso`), auditoría ciega (`ING-02`) con carril aislado para `ING-11` (ORCID ISO 7064 Mod 11-2) y `REF-03`, suplementos ausentes (`ING-05`), PII clínica incluyendo RUT chileno Módulo 11 (`ING-06`) y cronología (`ING-10`).
- **Pre-ficha asistida (`appraisal.py`):** Carga diferida de 11 plantillas YAML (`JBI` ×5, `RoB 2`, `AMSTAR-2`, `NOS`, `SANRA`, `MQS`, `AGREE II`) sin puntajes automáticos.
- **Forense visual y laboratorio (`IMG-01..07`, `BIO-01..02`):** `dHash`/`pHash`, OpenCV ORB+RANSAC (`cv2.setRNGSeed(0)`), *copy-move* intra-imagen, empalmes de Western blot/geles, DPI/resolución, coherencia de `N` en pies, EXIF/XMP (`defusedxml`), registro público **ICLAC v14** (608 líneas celulares: 560 de Tabla 1 + 48 de Tabla 2, con desambiguación estricta) y secuencias/cebadores IUPAC.
- **Estadística y tablas (`NUM-01..08`, `PSI-01`, `SYN-01..02`, `TAB-01..05`):** GRIM, GRIMMER, `statcheck` (`t`, `F`, `chi2`, `r`, `z`), cuadratura `n/N`, coherencia y simetría logarítmica de IC 95 %, Carlisle/últimos dígitos, potencia, efecto, confiabilidad muestral, heterogeneidad, duplicación exacta/difusa, microdatos vs. tablas, centinelas y simulación encubierta (`TAB-05a/b/c`).
- **Referencias, afirmaciones, redacción y reproducibilidad (`REF-01..03`, `CLM-01..06`, `RED-01..04`, `REP-01..05`):** Cascada DOI/ISBN con política anti-sesgo para literatura gris y fallback mundial al Handle System (`doi.org`), semilla curada offline de retractaciones biomédicas reales (`curated-seed` + índice ampliado vía `--rw-index` + cobertura vía `--online` en Crossref/OpenAlex), **rastreo opt-in de linaje zombie de segundo grado (`REF-02c`, `--trace-zombie-lineage`, desactivada por defecto)** que reutiliza `message.reference[].DOI` de Crossref sin peticiones HTTP extra para detectar cadenas `Manuscrito -> B -> R` en severidad `INFORMATIVO` (`EXPERIMENTAL`, `NEUTRO_INFORMATIVO`, `human_review_required=True`, sujeta a revisión humana del texto completo de `B`), scraping OA ético (`robots.txt`, *rate-limit*, sin evadir paywalls) con BM25 y contraste lado a lado, detección *in silico* vs. experimental, léxico curado de *tortured phrases* (`RED-01`) y restos de IA (`RED-02`) en severidad `ADVERTENCIA`/`EXPERIMENTAL` (nunca disparan `exit=3` por sí solos), guías EQUATOR, sintaxis booleana PRISMA-S, paquete FAIR, análisis estático de scripts y ejecución acotada *best-effort* opt-in (`--run-sandbox`).

## CI/CD, pruebas y validación
- **`ci.yml`:** Ejecuta `pytest -v`, la suite sintética de regresión en CI ([tests/benchmark_gold_standard/run_benchmark.py](tests/benchmark_gold_standard/run_benchmark.py), que falla con `exit=1` si cualquier control negativo dispara `CRITICO` `STABLE`) y `pip-audit` en Python 3.11 y 3.12.
  - *Nota metodológica:* [tests/benchmark_gold_standard/README.md](tests/benchmark_gold_standard/README.md) documenta la **suite sintética de CI** (controles sintéticos limpios y defectuosos), distinta e independiente de la evaluación piloto empírica realizada externamente sobre PDFs reales de Acceso Abierto. La tabla pública reproducible de los 30 DOIs Open Access de la Tanda 2 y sus métricas post-calibración está disponible en [docs/validation/tanda2_30_oa_benchmark.md](docs/validation/tanda2_30_oa_benchmark.md).
- **`release.yml`:** Compila ejecutables autocontenidos con PyInstaller para Linux, macOS y Windows (empaquetando `config/` y `resources/` con `--add-data`), ejecuta un *smoke test* real del binario compilado y genera `SHA256SUMS.txt` en GitHub Releases.
- **`pages.yml`:** Construye el wheel puro Python dentro de `web_pwa/wheels/` y despliega `web_pwa/` en GitHub Pages ($0).

```bash
pytest -v
```

## Citación
> Salinas Pérez, A. B. (2026). *Health Integrity Metaudit* (v1.0.0). ORCID: `0009-0004-7046-5564`. Repositorio: https://github.com/AronSP-zi/health-integrity-metaudit. Ver [CITATION.cff](CITATION.cff).
