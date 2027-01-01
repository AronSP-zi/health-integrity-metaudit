# Especificación Maestra (`v1.6.0`) — Health Integrity Metaudit

**Propósito:** Filtro automatizado, gratuito, determinístico y reproducible de integridad científica y reproducibilidad pre-revisión por pares (*pre-peer-review desk-check*) para manuscritos en ciencias de la salud.  
**Entorno base:** `Python 3.11+` (`pyproject.toml`, paquete `health_audit`, `opencv-python-headless`, `defusedxml` para seguridad XML y compatibilidad Linux/CI sin GUI).  
**Distribución ($0):** GitHub + Zenodo (DOI permanente) + GitHub Releases (Windows/macOS/Linux) + GitHub Pages (PWA estática para Android, iOS y escritorio).  
**Licenciamiento dual:** `MIT` (código fuente y pruebas, con cláusula *"AS IS"* sin garantías ni responsabilidad) + `CC-BY 4.0` (especificaciones, rúbricas, catálogos y documentación).  
**Autor / ORCID:** Aron Benjamín Salinas Pérez (`0009-0004-7046-5564`).

> **Cambios clave en `v1.6.0` (desde `v1.5.1`):** corrección de la regla de triage (exige `severity == "CRITICO"` + `maturity == "STABLE"` para `ALTA_PRIORIDAD` unitaria; evita falsos positivos de `IMG-06` por EXIF de Photoshop/Illustrator), reforma estadística y de columnas derivadas en `TAB-05`, política de egreso en 2 niveles en `SEC-02` + anti-SSRF por salto de redirección con `ipaddress.is_global`, carril aislado de identidad compartido para `ING-11` y `REF-03`, protección anti-sesgo onomástico/regional en `ING-11` y `REF-01a`, adición de `Reporte de caso (CARE)` a la matriz `ING-01`, simetría logarítmica de IC 95 % en `NUM-05`, validación RUT Módulo 11 en `ING-06`, empaquetado `pyproject.toml` + `src/health_audit/`, adaptador PDF compatible con Pyodide, CSP diferenciada para `web_pwa/` y subcomando `health-audit mail`.

---

## 1. Principios no negociables y marco ético-legal

1. **Diagnóstico sin reparación (`META-04`):** El sistema reporta exclusivamente el código de regla, la familia, la capa auditada, la clasificación de patrón, la ubicación exacta (página, párrafo, tabla, figura o DOI) y la evidencia literal verificable (incluyendo omisiones objetivas de apartados obligatorios o anexos referenciados). **Nunca** reescribe texto, corrige datos ni sugiere cambios que puedan usarse para maquillar anomalías. La verificación automática comprueba que los SHA-256 de todos los archivos de entrada permanezcan idénticos antes y después de la corrida y que las plantillas de salida no emitan parches ni texto reescrito.
2. **Separación entre error probable y patrón compatible con manipulación/fabricación:** Ningún algoritmo puede probar intención psicológica, pero sí puede **diferenciar patrones técnicos** clasificando cada hallazgo en un conjunto cerrado (`pattern_class`):
   - `PROBABLE_ERROR_HONESTO`: fallos aislados compatibles con descuido humano (ej. un redondeo de *p* que no cambia significancia, una abreviatura sin definir, un código `999` olvidado sin limpiar, una errata menor en DOI o una referencia huérfana).
   - `FALLO_METODOLOGICO_O_REPORTE`: omisiones graves de rigor o trazabilidad (ej. ausencia de comité de ética, financiamiento, afiliación o suplementos referenciados, falta de cegamiento/revisión doble, cadena booleana rota, cita a artículo zombie sin aviso, ORCID inválido/inexistente, cita sin DOI no verificable o parafraseo sin respaldo en la fuente citada).
   - `COMPATIBLE_CON_MANIPULACION_O_FABRICACION`: señales forenses de alta especificidad muy improbables por azar (ej. bandas rotadas/clonadas o empalmes ocultos en *Western blots*, bloques duplicados con ruido artificial $+0{,}01$, datos simulados/computacionales presentados como experimentales reales, texto blanco con *prompt injection*, DOIs inventados con HTTP 404 en todas las agencias o que apuntan a otra obra, citas textuales entrecomilladas inexistentes en la fuente, o convergencia de múltiples fallos críticos independientes). El reporte siempre aclara que la adjudicación final de mala conducta o fraude corresponde al comité editorial o institucional.
   - `NEUTRO_INFORMATIVO`: clasificación reservada exclusivamente para hallazgos informativos o internos sin carga de riesgo (ej. clasificación de diseño `ING-01`, confirmación de anonimización `ING-02`, metadatos EXIF de edición de maquetación sin contradicción en `IMG-06` o cita retractada correctamente contextualizada en `REF-02b`).
3. **Abstención segura (*Fail-Safe Abstention*) y control de madurez (`STABLE` vs. `EXPERIMENTAL`):**
   - Si el parser detecta ambigüedad (tabla rota, grados de libertad faltantes, diseño `ING-01` incierto, PDF sin capa de texto, perfil ORCID con visibilidad privada o fuente citada bajo paywall), la regla **se abstiene** y se registra en `rules_not_verified` con motivo explícito en lugar de emitir `CRITICO`.
   - Toda regla declara un nivel `maturity`: solo las reglas **`STABLE`** (en fase Beta: verificadas con `0` falsos `CRITICO` en la suite sintética determinista de CI y trazabilidad verificada; hoja de ruta hacia validación externa ampliada de $\ge 20+20$ casos reales con precisión $\ge 95\,\%$, ver §6.2) con `severity == "CRITICO"` pueden elevar el triage a `ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD`. Las **`EXPERIMENTAL`** quedan acotadas a `ADVERTENCIA` hasta superar validación empírica.
4. **Exención total de responsabilidad:** Todo reporte HTML/JSON, el `README.md` y `DISCLAIMER.md` declaran explícitamente que esta es una herramienta técnica de apoyo entregada *"tal cual"* (*AS IS*), que no sustituye el criterio humano ni editorial y que el autor no asume responsabilidad por decisiones tomadas a partir de sus resultados.
5. **Citación obligatoria visible:** Cada reporte generado incluye al pie la cita lista para copiar (`Auditado con health-integrity-metaudit vX.Y.Z — DOI Zenodo`) más un recuadro con el párrafo breve listo para pegar en *Métodos* o *Agradecimientos*, respaldado por `CITATION.cff` y `.zenodo.json`.
6. **Auditoría ciega anti-sesgo (`ING-02`) con carril aislado de identidad (`ING-11` y `REF-03`):** Antes de correr cualquier regla científica, el módulo de ingesta extrae al **carril aislado de identidad** únicamente: (a) los identificadores ORCID y apellidos/nombres normalizados de los autores del manuscrito, y (b) un indicador estrictamente binario de presencia/ausencia de afiliación institucional. Luego remueve autores, afiliaciones y país del texto principal. Solo `ING-11` (validación ORCID/presencia de afiliación) y `REF-03` (cálculo ciego de tasa de autocitación mediante intersección de apellidos normalizados/ORCID contra la bibliografía) consultan ese carril. Nunca se usa la institución, país, idioma materno ni prestigio como señal de riesgo.
7. **Determinismo primero, heurística separada (`META-02`):** Toda regla basada en aritmética, lógica, visión computacional clásica o APIs abiertas es **100 % determinística**. Está prohibido usar `random`, `uuid4`, `np.random`, depender del orden de `set` o `os.listdir`/`Path.rglob` sin `sorted()`, o depender del `hash()` nativo de Python (afectado por `PYTHONHASHSEED`); en OpenCV se fija obligatoriamente `cv2.setRNGSeed(0)` antes de RANSAC. Cualquier análisis semántico complejo (como `CLM-02b` y `CLM-06b`) vive en módulos opcionales desactivados por defecto (`--enable-heuristics`), etiquetados como `HEUR — VERIFICACIÓN HUMANA`, y nunca bloquea ni dispara `ALTA_PRIORIDAD` por sí solo.
8. **Meta-auditoría por capas e incertidumbre explícita (`META-01`, `META-03`):** Todo hallazgo indica la capa de origen (**Capa 1:** archivo local; **Capa 2:** repositorio suplementario; **Capa 3:** agencias PID como Crossref/DataCite/ORCID/ClinicalTrials; **Capa 4:** agregadores y repositorios OA como OpenAlex/PubMed/Europe PMC/Unpaywall/Retraction Watch/OpenLibrary). Todo reporte cierra con el bloque fijo **"Incertidumbre y qué NO pudo verificar esta auditoría"**.
9. **Privacidad por diseño, ciberseguridad defensiva y scraping ético (`SEC-01..05`):** El filtro opera en modo `--offline` por defecto. Jamás envía texto del manuscrito, microdatos ni datos personales (PII) a servidores externos. En `--online` aplica una política de egreso en dos niveles (`SEC-02`): Nivel 1 restringido a la *allowlist* estricta de APIs académicas públicas; Nivel 2 (solo con `--verify-citations-fulltext`) habilitado únicamente para URLs HTTPS de acceso abierto legal resueltas desde Europe PMC, Unpaywall u OpenAlex, con `robots.txt`, validación anti-SSRF en cada salto de redirección (`ipaddress.is_global`) y sin eludir jamás paywalls ni CAPTCHAs. Todo archivo entrante o descargado se trata como potencialmente hostil (defensa contra XXE, *zip bombs*, *path traversal*, macros/JS, *CSV formula injection*, XSS y limpieza garantizada de temporales a nivel de sistema de archivos).

---

## 2. Arquitectura del repositorio (Multiplataforma $0)

```text
health-integrity-metaudit/
├── pyproject.toml                     # Empaquetado PEP 621, entrypoint `health-audit`, wheel compatible con Pyodide
├── specs/
│   └── 00_MASTER_SPEC.md              # Fuente de verdad única (v1.6.0)
├── src/
│   └── health_audit/
│       ├── __init__.py                # Versión canónica (__version__) y metadatos del paquete
│       ├── models.py                  # Esquemas estrictos: Finding, AuditManifest, ResubmissionDiff, enums y ordenamiento
│       ├── manifest.py                # META-01..05: entorno, CPU/cores, UTF-8, SHA-256, run_id, diff v1→v2, verify META-04
│       ├── cli.py                     # CLI determinística: `health-audit run ...` y `health-audit mail ...`
│       ├── config/
│       │   └── default_thresholds.yaml # Umbrales numéricos, tolerancias, madurez, allowlist y matriz de aplicabilidad
│       ├── ingest/
│       │   ├── loader.py              # Adaptador PDF (PyMuPDF Desktop / pypdf-pdfminer PWA), DOCX (defusedxml), TXT/MD, es/en
│       │   ├── anonymizer.py          # ING-02: remoción de autores/afiliaciones/país; carril aislado para ING-11 y REF-03
│       │   ├── security.py            # SEC-01..05: texto oculto, prompt injection, egreso 2 niveles, anti-SSRF, hardening, XSS
│       │   └── oa_scraper.py          # Modo scraping ético OA (--verify-citations-fulltext): Europe PMC, Unpaywall, HTML/PDF
│       ├── checks/
│       │   ├── governance.py          # ING-01..11: diseño (incl. CARE), ética, suplementos, PII (RUT Mod-11), cronología, IA, ceguera, ORCID
│       │   ├── appraisal.py           # Pre-ficha asistida enrutada por contexto (JBI, MQS, RoB 2, AMSTAR-2, NOS, SANRA, CARE)
│       │   ├── references.py          # REF-01a/b, REF-02a/b, REF-03: Crossref, OpenAlex, DataCite, OpenLibrary, Retraction Watch
│       │   ├── statistics.py          # NUM-01..08 (incl. simetría log IC 95 %), PSI-01, SYN-01..02
│       │   ├── tabular.py             # TAB-01..05: duplicados, microdatos vs. tablas, centinelas, simulación (AST + precisión + GoF)
│       │   ├── images.py              # IMG-01..07: dHash/pHash, OpenCV ORB/SIFT (cv2.setRNGSeed(0)), copy-move, EXIF/XMP, empalmes
│       │   ├── biomed.py              # BIO-01..02: registro ICLAC y validación básica de secuencias/reactivos
│       │   ├── reproducibility.py     # REP-01..05: sintaxis booleana PRISMA-S, FAIR, código, licencias, sandbox
│       │   ├── claims.py              # CLM-01..06 (CLM-02a/b, CLM-06a DET / CLM-06b HEUR)
│       │   └── writing.py             # RED-01..04: tortured phrases, restos IA (con excepción contextual LLM), CONSORT/PRISMA/STROBE/CARE/SANRA
│       ├── reporting/
│       │   ├── builder.py             # Generador de audit_manifest.json, diff, triage, pre-ficha y reporte_autor.html (anti-XSS/CSP)
│       │   └── mailer.py              # Generador de email_draft.txt y envío SMTP opt-in (subcomando `health-audit mail`, --dry-run por defecto)
│       └── resources/
│           ├── catalog_manifest.json  # Versiones, licencias, fechas de corte y SHA-256 de todos los catálogos offline
│           └── appraisal_checklists/  # YAML modulares (jbi_rct, jbi_observational, jbi_sr, jbi_qualitative, jbi_case_report, mqs, rob2, amstar2, nos, sanra)
├── web_pwa/                           # Fase final: PWA estática (Pyodide/WASM, zero-upload, CSP para WASM) en GitHub Pages ($0)
├── tests/
│   ├── fixtures/
│   │   ├── synthetic_clean/           # ECA limpio, RS limpia (con cita zombie contextualizada), Narrativa limpia, Reporte de caso CARE limpio
│   │   ├── synthetic_faulty/          # Casos con fallos inyectados (error honesto, manipulación, ORCID/suplementos ausentes, RUT/PII, XSS/XXE)
│   │   └── offline_api_mocks/         # Respuestas cacheadas de Crossref, OpenAlex, DataCite, ORCID, Unpaywall, Europe PMC y HTML/PDF OA
│   ├── benchmark_gold_standard/       # Protocolo de validación real (20 limpios + 20 positivos conocidos -> precisión/recall)
│   ├── test_determinism.py            # AST check (0 aleatoriedad/hash/listdir sin orden) + salida idéntica entre corridas
│   ├── test_security.py               # Egreso 2 niveles, anti-SSRF con redirecciones e IPv4-mapped IPv6, XXE/zip-bomb/path-traversal, XSS, PII, tmp
│   └── test_*.py                      # Pruebas unitarias e integración por familia
├── docs/
│   ├── SOFTWARE_MANAGEMENT_PLAN.md    # Plan de Gestión de Software (SMP)
│   ├── SECURITY_AND_PRIVACY.md        # Modelo de amenazas, privacidad clínica (PII/GDPR/HIPAA/Ley 21.719) y política zero-retention
│   └── TAXONOMIA_SEVERIDAD.md         # Criterios de error probable vs. manipulación, certeza, madurez, triage y límites
├── .github/workflows/
│   ├── ci.yml                         # pytest + determinismo + seguridad + pip-audit en cada push (Python 3.11)
│   └── release.yml                    # Ejecutables gratuitos (Windows/macOS/Linux) con checksums SHA-256 en GitHub Releases
├── DISCLAIMER.md                      # Exención explícita de responsabilidad
├── CITATION.cff                       # Cita automática en GitHub (ORCID + DOI Zenodo)
├── .zenodo.json                       # Metadatos de archivado permanente en Zenodo
├── requirements.txt                   # Dependencias congeladas con versiones exactas
├── environment.yml                    # Entorno Conda reproducible
├── LICENSE                            # MIT estándar ("AS IS")
├── LICENSE-DOCS-DATA.md               # CC-BY 4.0 (incluyendo avisos de licencia de catálogos terceros como Retraction Watch / ICLAC)
└── README.md
```

### Stack de librerías y compatibilidad multiplataforma (`Desktop-Full` vs. `PWA-Core`)
- **Ingesta PDF con adaptador (`ingest/loader.py`):** En `Desktop-Full` utiliza `PyMuPDF` (`fitz`) para extracción de texto, layout, fuentes, colores de texto, capas OCG y detección `SEC-01`/`SEC-04`. En `PWA-Core` (Pyodide/WASM, donde `PyMuPDF` no compila) conmuta automáticamente al backend puro Python (`pypdf` / `pdfminer.six` o puente `pdf.js`), registrando en `rules_not_verified` cualquier sub-chequeo dependiente de inspección de renderizado avanzado.
- **Documentos, datos y análisis:** `python-docx` + `defusedxml` (DOCX endurecido), `PyYAML` (`yaml.safe_load` obligatorio), `numpy`, `scipy`, `Pillow`, `imagehash`, `httpx` o `urllib3`/`requests` con `verify=True` y `allow_redirects=False` en el cliente central de red. `opencv-python-headless` es dependencia opcional de `Desktop-Full` (`[desktop]`) para mantener el núcleo 100 % importable en Pyodide.

---

## 3. Contratos de datos estrictos (`models.py`), determinismo y triage

### Mapeo oficial: 11 familias temáticas ↔ 13 códigos `family`
El catálogo se organiza en **11 familias temáticas** (Sección 7) y **13 códigos `family`** en `Finding.family` porque la Familia temática 4 agrupa los prefijos `NUM`, `PSI` y `SYN`:

| Familia temática | Códigos `family` permitidos |
| :--- | :--- |
| 1. Gobernanza, ética, rigor, ceguera e identidad | `ING` |
| 2. Forense de imágenes y figuras | `IMG` |
| 3. Integridad biomédica de laboratorio | `BIO` |
| 4. Forense estadística, psicométrica y de síntesis | `NUM`, `PSI`, `SYN` |
| 5. Tablas, microdatos y simulación encubierta | `TAB` |
| 6. Referencias y artículos zombies | `REF` |
| 7. Afirmaciones, verificación OA y engaño *in silico* | `CLM` |
| 8. Redacción científica y huella de *paper mills* | `RED` |
| 9. Reproducibilidad, código y búsquedas | `REP` |
| 10. Seguridad anti-evasión, privacidad y ciberseguridad | `SEC` |
| 11. Trazabilidad y gobernanza del propio filtro | `META` |

### Esquema `Finding`
Todo módulo produce y valida estas estructuras (con validación estricta de tipos/enums y ordenamiento determinístico por `(severity_rank, pattern_rank, rule_id, location, finding_id)`):

```python
Finding = {
    "finding_id": "a9f4c21e8b30",      # SHA-256[:12] canónico de (rule_id, normalized_target, evidence_fingerprint)
    "rule_id": "TAB-05a",              # Código único de regla o subregla
    "family": "TAB",                   # Uno de los 13 códigos: ING|IMG|BIO|NUM|PSI|SYN|TAB|REF|CLM|RED|REP|SEC|META
    "layer": "Capa 1-2",               # Capa(s) auditadas ("Capa 1", "Capa 1-2", "Capas 3-4", "Interna", etc.)
    "certainty": "DET",                # "DET" | "HEUR"
    "maturity": "STABLE",              # "STABLE" | "EXPERIMENTAL"
    "severity": "CRITICO",             # "CRITICO" | "ADVERTENCIA" | "INFORMATIVO"
    "pattern_class": "COMPATIBLE_CON_MANIPULACION_O_FABRICACION",
    # Valores permitidos para pattern_class:
    # - "PROBABLE_ERROR_HONESTO"
    # - "FALLO_METODOLOGICO_O_REPORTE"
    # - "COMPATIBLE_CON_MANIPULACION_O_FABRICACION"
    # - "NEUTRO_INFORMATIVO" (solo cuando severity == "INFORMATIVO" o regla interna)
    "location": "supplementary/analysis.py (línea 42)",
    "evidence": "El script adjunto invoca `np.random.normal` para generar `glucose_mg_dl` sin declarar simulación ni imputación en el manuscrito.",
    "retraction_taxonomy": None,       # Opcional (solo REF-02a/b)
    "human_review_required": False     # True obligatorio si certainty == "HEUR" o maturity == "EXPERIMENTAL"
}
```

### Reglas de determinismo (`run_id`, `finding_id`, evidencia literal y timestamps)
- **`run_id` determinístico:** Calculado como `SHA-256[:16]` de la serialización JSON canónica (`sort_keys=True`, UTF-8) de: lista ordenada de `(relative_path, sha256)` de todos los archivos de entrada + `__version__` + `config_sha256` (umbrales efectivos) + `catalog_manifest_sha256` + modo (`offline`/`online`) + flags activos (`--verify-citations-fulltext`, `--enable-heuristics`, `--run-sandbox`, `--appraisal-scale`, `--lang`). Nunca depende del reloj ni de `uuid4`.
- **`finding_id` canónico y estable entre versiones (`META-05`):** Calculado con `SHA-256[:12]` sobre `f"{rule_id}|{canonical(normalized_target)}|{canonical(evidence_fingerprint)}"` en UTF-8, donde `canonical()` aplica normalización Unicode NFC, minúsculas, colapso de espacios en blanco y redondeo fijo a 4 decimales para números flotantes, excluyendo número de página o párrafo para que `resubmission_diff.json` clasifique fielmente `resolved`, `persisting` y `new` aunque cambie la paginación entre v1 y v2.
- **Evidencia literal verificable en 5 segundos:** Todo `Finding.evidence` incluye el valor o fragmento literal extraído junto al valor recalculado o pasaje contrastado (en `CLM-02a/b`: *"Afirmación del manuscrito"* vs. *"Pasaje más cercano en la fuente citada + sección/página + URL/DOI OA"*). Nunca incluir PII crudo de pacientes en `evidence` (en `ING-06` enmascarar los valores, ej. `12.***.***-*`, `j***@***.cl`).
- **Igualdad entre corridas (`test_determinism.py`):** El campo `timestamp_utc` de `audit_manifest.json` se excluye explícitamente de la comparación determinística (o se fija con `--fixed-timestamp 2026-01-01T00:00:00Z` en pruebas). Todos los demás campos y el HTML generado deben ser idénticos byte a byte.

### Regla de triage agregado (`builder.py`)
Al consolidar todos los hallazgos, el reporte asigna un nivel de revisión editorial (nunca una acusación legal). **Las reglas `EXPERIMENTAL` y cualquier hallazgo con `severity != "CRITICO"` jamás pueden disparar `ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD` por sí solos:**

- **`LIMPIO_O_MENOR`**: cero hallazgos `CRITICO`, cero `FALLO_METODOLOGICO_O_REPORTE` y cero `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (solo `PROBABLE_ERROR_HONESTO`, `NEUTRO_INFORMATIVO` o cero hallazgos).
- **`REVISION_METODOLOGICA_REQUERIDA`**: presencia de al menos un `FALLO_METODOLOGICO_O_REPORTE`, o 1–2 hallazgos `CRITICO` independientes sin `COMPATIBLE_CON_MANIPULACION_O_FABRICACION`, o hallazgos `EXPERIMENTAL`/`ADVERTENCIA` que requieren verificación editorial antes de arbitraje.
- **`ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD`**: se cumple cualquiera de las dos condiciones:
  1. Al menos un hallazgo con **`maturity == "STABLE"` Y `severity == "CRITICO"` Y `pattern_class == "COMPATIBLE_CON_MANIPULACION_O_FABRICACION"`**; o
  2. Convergencia de **$\ge 3$ hallazgos `CRITICO` independientes de reglas `STABLE`** (provenientes de distintas reglas o unidades de datos independientes).
  *(Requiere evaluación editorial/institucional para determinar si existió error grave o mala conducta).*

### Salidas por corrida (`audit_output/<run_id>/`)
1. **`audit_manifest.json`:** metadatos del entorno (versión app, Python, librerías, SO, CPU, *cores*, `UTF-8`, `timestamp_utc`), `config_sha256`, `catalog_versions` (nombre, versión, licencia, fecha de corte y SHA-256 de cada recurso offline), endpoints consultados, SHA-256 pre y post corrida de cada archivo de entrada (`META-04`), SHA-256 de cada salida, `rules_executed`, `rules_passed`, `rules_not_applicable`, `rules_not_verified` (con motivo explícito, incluyendo paywalls, PDFs escaneados y perfiles ORCID privados), `appraisal_prefill`, conteo por severidad y por `pattern_class`, nivel de triage y lista ordenada de `Finding`.
2. **`reporte_autor.html`:** informe autocontenido sin dependencias externas, escape estricto anti-XSS y cabecera CSP estricta (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`), separación visual entre `DET` vs. `HEUR`, `STABLE` vs. `EXPERIMENTAL` y por `pattern_class`, comparativa lado a lado para `CLM-02a/b`, sección separada de **Pre-ficha asistida de evaluación crítica**, bloque fijo de límites/incertidumbre (`rules_not_verified`), aviso legal de exención de responsabilidad y recuadro de citación listo para pegar en *Métodos*.
3. **`resubmission_diff.json`:** generado con `--previous-manifest <path>`, listando hallazgos `resolved`, `persisting` y `new` emparejados por `finding_id`.
4. **`email_draft.txt`:** generado mediante `health-audit mail` (o cuando se pasa `--generate-email-draft` en `run`), enumerando únicamente los problemas detectados (sin proponer soluciones ni reescrituras).

---

## 4. Contrato de CLI, códigos de salida, idiomas, red, scraping ético y ciberseguridad

### Firma de la CLI (`src/health_audit/cli.py`)
```text
# Subcomando principal de auditoría (sin efectos secundarios SMTP)
health-audit run --input <archivo_o_carpeta> --out <directorio_salida>
                 [--offline | --online]                     # Defecto: --offline (SEC-02)
                 [--verify-citations-fulltext]              # Defecto: False (requiere --online; scraping OA Nivel 2)
                 [--enable-heuristics]                      # Defecto: False (META-02; activa CLM-02b, CLM-06b)
                 [--run-sandbox]                            # Defecto: False (REP-05, opt-in estricto)
                 [--appraisal-scale auto|jbi|mqs|rob2|amstar2|nos|sanra|care|none]  # Defecto: auto (según ING-01)
                 [--lang es|en|auto]                        # Defecto: auto
                 [--config <thresholds.yaml>]               # Defecto: default_thresholds.yaml empaquetado
                 [--previous-manifest <path.json>]          # Opcional (META-05)
                 [--fixed-timestamp <ISO-8601-UTC>]         # Opcional (pruebas determinísticas)
                 [--generate-email-draft]                   # Defecto: True (escribe email_draft.txt sin enviar correo)
                 [--max-size-mb <int>]                      # Defecto: 50 (manuscrito/paquete)
                 [--max-source-mb <int>]                    # Defecto: 20 (por HTML/PDF OA descargado)
                 [--timeout <segundos>]                     # Defecto: 10 (por request HTTP)

# Subcomando dedicado para borrador o envío SMTP opt-in (nunca implícito en `run`)
health-audit mail --manifest <audit_manifest.json> --out <directorio_salida>
                  [--dry-run | --send]                      # Defecto: --dry-run (SMTP requiere --send y variables de entorno)
```

### Códigos de salida (*exit codes*)
| Código | Significado |
| :--- | :--- |
| `0` | Corrida completada — Triage `LIMPIO_O_MENOR` |
| `2` | Corrida completada — Triage `REVISION_METODOLOGICA_REQUERIDA` |
| `3` | Corrida completada — Triage `ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD` |
| `1` | Error técnico de ejecución (archivo corrupto, ruta inexistente, exceso de `--max-size-mb`, archivo bloqueado por `SEC-04`, combinación inválida de flags o error de configuración) |

### Idiomas, normalización numérica y PDFs escaneados (`ingest/loader.py`)
- **Idiomas soportados:** Español (`es`) e inglés (`en`), incluyendo manuscritos bilingües (título/resumen en ambos idiomas). Todas las expresiones regulares de gobernanza, estadística y redacción cuentan con patrones explícitos para ambos idiomas.
- **Separadores decimales:** Normalización consciente del idioma para distinguir coma decimal (`p = 0,04`, `DE = 1,25`) y separador de miles (`N = 1.250` vs. `N = 1,250`) antes de correr `NUM-01..08` y `TAB-01..05`.
- **PDFs escaneados sin capa de texto:** Si un PDF tiene una densidad promedio `< 50` caracteres extraíbles por página, el cargador registra las reglas dependientes de texto en `rules_not_verified` (motivo: `PDF_SIN_CAPA_TEXTO_OCR_REQUERIDO`) y evita disparar falsos positivos de omisión.

### Privacidad, política de egreso en 2 niveles y ciberseguridad defensiva (`SEC-02..05`)
- **Política de egreso en 2 niveles (`SEC-02`):** El cliente HTTP central exige TLS verificado (`verify=True` obligatorio; prohibido `verify=False`) y desactiva redirecciones automáticas (`allow_redirects=False`), validando cada salto manualmente (máximo `5` saltos):
  - **Nivel 1 (`--online` estándar):** Solo permite conexiones HTTPS hacia la *allowlist* estricta de APIs académicas públicas: `api.crossref.org`, `api.openalex.org`, `api.datacite.org`, `eutils.ncbi.nlm.nih.gov`, `pub.orcid.org`, `clinicaltrials.gov`, `api.osf.io`, `openlibrary.org`, `api.unpaywall.org`, `www.ebi.ac.uk` (Europe PMC), `pmc.ncbi.nlm.nih.gov`, `zenodo.org` y `api.figshare.com`.
  - **Nivel 2 (`--online --verify-citations-fulltext`, `ingest/oa_scraper.py`):** Solo bajo activación explícita. Jamás envía texto del manuscrito hacia fuera: únicamente resuelve DOI/PMCID públicos y descarga texto completo OA desde (1) JATS XML/HTML en **Europe PMC / PMC**, o (2) URLs HTTPS de acceso abierto legal devueltas estrictamente por **Unpaywall** u **OpenAlex `best_oa_location`**.
  - **Protección anti-SSRF en cada salto (Nivel 1 y Nivel 2):** Antes de abrir la conexión y antes de seguir cualquier redirección HTTP (`301/302/303/307/308`), resuelve DNS (`AF_INET` y `AF_INET6`) y verifica que **todas** las IPs resueltas cumplan `ipaddress.ip_address(ip).is_global` (bloqueando automáticamente `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `0.0.0.0/8`, CGNAT `100.64.0.0/10`, multicast, `::1`, `fc00::/7`, `fe80::/10` e IPv4 mapeadas en IPv6 `::ffff:127.0.0.1`). Respeta `robots.txt`, aplica *rate limit* determinístico (`<= 1 req/s` por dominio), valida `Content-Type` (`text/html`, `application/pdf`, `application/xml`), impone tope `--max-source-mb 20` y pasa todo documento descargado por el parser endurecido (`SEC-04`).
  - **Prohibición de evasión:** Jamás elude paywalls, logins ni CAPTCHAs. Si la fuente no es de acceso abierto, verifica únicamente contra el *abstract* abierto disponible y registra la cita en `rules_not_verified` (`FUENTE_BAJO_PAYWALL_SOLO_ABSTRACT`).
- **Polite pool, límites de tasa y fallo elegante:** Toda petición incluye `User-Agent: health-integrity-metaudit/<version> (mailto:<AUDIT_API_EMAIL>)`. PubMed limita a `<= 3 req/s` sin API key. Timeout `10 s` y máximo `2` reintentos determinísticos (`1 s`, `2 s`); ante fallos HTTP 429/5xx o timeouts, degrada a `rules_not_verified`.
- **Cero retención a nivel de sistema de archivos (`SEC-03`):** Todo archivo temporal (incluidos HTML/PDF OA descargados) se crea en un directorio efímero `0700` y se elimina en bloque `finally` incluso ante excepciones o `SIGINT`/`SIGTERM` (garantizando cero retención a nivel del sistema de archivos del SO; sin prometer borrado físico criptográfico en SSD/COW). En `web_pwa/`, el procesamiento ocurre 100 % en memoria local del navegador (*zero-upload*).
- **Endurecimiento contra archivos hostiles (`SEC-04`):** `defusedxml` obligatorio (anti-XXE / *billion laughs*), validación anti-*zip bomb* (ratio `<= 100:1`, máximo `200 MB` descomprimido), bloqueo de *path traversal* (`../` y enlaces simbólicos fuera de raíz), detección de contenido activo en PDF (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`) y macros VBA en Office (`vbaProject.bin`), y saneamiento anti-*CSV formula injection* (prefijos `=`, `+`, `-`, `@`, `\t`, `\r`).
- **Seguridad de salida HTML, CSP diferenciada y cadena de suministro (`SEC-05`):**
  - Escape HTML estricto anti-XSS en todos los campos renderizados.
  - CSP en `reporte_autor.html`: `default-src 'none'; style-src 'unsafe-inline'; img-src data:;`.
  - CSP en `web_pwa/` (compatible con Pyodide/WASM): `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' <dominios API Nivel 1>; object-src 'none'; base-uri 'none';` (activos Pyodide autoalojados o fijados con SRI).
  - `pip-audit` obligatorio en CI y checksums SHA-256 en cada release.
- **Caché y snapshots offline (`resources/`):** Consultas cacheadas por clave determinística (DOI/ISBN/ORCID). Catálogos offline versionados en `catalog_manifest.json` con `version`, `license`, `source_url`, `snapshot_date` y `sha256` (incluyendo snapshot abierto de Retraction Watch vía Crossref y registro ICLAC).

---

## 5. Matriz de aplicabilidad por diseño (`ING-01`) y Pre-ficha de Evaluación Crítica (`appraisal.py`)

### 5.1 Matriz de aplicabilidad de reglas forenses
`ING-01` clasifica el diseño del manuscrito una sola vez (incluyendo `Reporte de caso / Serie de casos` para alinear con `CARE`) y ejecuta exclusivamente las reglas aplicables (`OBL` = Obligatoria, `OPC` = Opcional si existe dato/archivo, `N/A` = No aplica y pasa a `rules_not_applicable`):

| Regla / Grupo | ECA | Observacional | Laboratorio / *In vitro* | RS / Metaanálisis | Revisión narrativa | Cualitativo | Reporte de caso (CARE) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ING-03` (Ética / Consentimiento) | `OBL` | `OBL` | `OPC` (tejido/animal) | `N/A` | `N/A` | `OBL` | `OBL` (consentimiento paciente) |
| `ING-04a` / `ING-04b` (Prerregistro) | `OBL` | `OPC` | `N/A` | `OBL` (PROSPERO/OSF) | `N/A` | `OPC` | `N/A` |
| `ING-05` (Datos, código y suplementos) | `OBL` | `OBL` | `OBL` | `OBL` | `OPC` | `OBL` | `OPC` |
| `ING-06` (Anonimización microdatos / PII) | `OBL` | `OBL` | `N/A` | `N/A` | `N/A` | `OBL` | `OBL` (anonimización caso) |
| `ING-09` (Doble revisión / Cegamiento) | `OBL` | `N/A` | `OPC` | `OBL` | `N/A` | `OBL` | `N/A` |
| `ING-11` (ORCID y presencia de afiliación) | `OBL` | `OBL` | `OBL` | `OBL` | `OBL` | `OBL` | `OBL` |
| `IMG-01..07` (Forense de imágenes) | `OPC` | `OPC` | `OBL` | `OPC` | `OPC` | `OPC` | `OPC` |
| `BIO-01..02` (ICLAC / Secuencias) | `N/A` | `N/A` | `OBL` | `N/A` | `N/A` | `N/A` | `N/A` |
| `NUM-01..08` (Forense estadística) | `OBL` | `OBL` | `OBL` | `OBL` | `N/A` | `N/A` | `OPC` (si reporta serie) |
| `PSI-01` (Confiabilidad muestral) | `OPC` | `OPC` | `N/A` | `N/A` | `N/A` | `N/A` | `N/A` |
| `SYN-01..02` (Cohortes / Heterogeneidad) | `N/A` | `N/A` | `N/A` | `OBL` | `N/A` | `N/A` | `N/A` |
| `TAB-01..05` (Tablas y microdatos) | `OBL` | `OBL` | `OBL` | `OBL` | `OPC` | `OPC` | `OPC` |
| `REF-01..03` (Referencias, libros, datasets, zombies) | `OBL` | `OBL` | `OBL` | `OBL` | `OBL` | `OBL` | `OBL` |
| `CLM-04` (Estándar SANRA) | `N/A` | `N/A` | `N/A` | `N/A` | `OBL` | `N/A` | `N/A` |
| `CLM-01..03`, `CLM-05..06`, `RED-01..04`, `SEC-01..05` | `OBL` | `OBL` | `OBL` | `OBL` | `OBL` | `OBL` | `OBL` |
| `REP-01` (PRISMA-S y booleanos) | `N/A` | `N/A` | `N/A` | `OBL` | `OPC` | `N/A` | `N/A` |
| `REP-02..05` (Datos FAIR / Código) | `OPC` | `OPC` | `OPC` | `OPC` | `N/A` | `OPC` | `N/A` |

*(Si `ING-01` detecta ambigüedad de diseño o un subtipo aún sin columna específica —ej. exactitud diagnóstica o protocolo—, se abstiene en las reglas dependientes del diseño y registra el motivo en `rules_not_verified`).*

### 5.2 Módulo acotado de Pre-ficha de Evaluación Crítica (carga diferida por contexto)
Las escalas de calidad metodológica **no se ejecutan todas ni emiten puntajes automáticos**, porque evalúan sesgo y validez interna (juicio experto). `checks/appraisal.py` opera bajo dos funciones acotadas:

1. **Enrutamiento y carga diferida (*lazy-loading*) por diseño (`ING-01`):** Solo carga desde `resources/appraisal_checklists/` los YAML del diseño detectado (o `--appraisal-scale`), extensible sin tocar Python:
   - `ECA` → `jbi_rct.yaml` + `rob2.yaml` (+ `mqs.yaml` opcional).
   - `Observacional` → `jbi_observational.yaml` + `nos.yaml` (+ `mqs.yaml` opcional).
   - `RS / Metaanálisis` → `jbi_sr.yaml` + `amstar2.yaml`.
   - `Revisión narrativa` → `sanra.yaml`.
   - `Cualitativo` → `jbi_qualitative.yaml`.
   - `Reporte de caso (CARE)` → `jbi_case_report.yaml` (alineado con ítems CARE).
   - `Laboratorio / In vitro` → `none` por defecto (extensible con `arrive.yaml` / `syrcle.yaml`).
2. **Separación estricta entre ítems objetivos y juicio humano:** Cada ítem declara `verifiability`: `OBJETIVO_TEXTUAL` (`EVIDENCIA_ENCONTRADA` con página/fragmento o `NO_LOCALIZADO_EN_TEXTO`) vs. `JUICIO_HUMANO` (`REQUIERE_JUICIO_HUMANO`, nunca calificado automáticamente ni con impacto en triage).

---

## 6. Umbrales numéricos, criterios refinados (`default_thresholds.yaml`) y Benchmark *Gold Standard*

### 6.1 Umbrales y criterios exactos por defecto
Todos los parámetros son sobreescribibles mediante `--config` y su hash (`config_sha256`) queda registrado en `audit_manifest.json` y en el `run_id`:

| Regla | Parámetros y criterios exactos por defecto |
| :--- | :--- |
| `ING-04a/b` (Prerregistro) | Validación offline de sintaxis (`NCT\d{8}`, `CRD420\d+`, `ISRCTN\d+`, `osf.io/...`). En `--online`, consulta JSON real en **ClinicalTrials.gov v2** y **OSF API**; para **PROSPERO** (sin API REST pública estable) valida sintaxis offline y registra la verificación remota en `rules_not_verified` (`PROSPERO_SIN_API_PUBLICA`). |
| `ING-06` (PII en microdatos clínicos) | Detecta RUT chileno con validación de **dígito verificador Módulo 11** (evita falsos positivos en IDs de muestra), DNI/SSN/MRN, correos electrónicos, teléfonos y fechas exactas de nacimiento/ingreso (distinguiéndolas de días relativos de seguimiento) en archivos de microdatos/anexos; enmascara siempre el valor en `evidence` (`12.***.***-*`). |
| `ING-10` (Cronología) | Solo alerta ante **contradicciones en dirección imposible** (ej. fecha de aprobación ética posterior al inicio del reclutamiento declarado en el texto, o fecha EXIF de captura de microscopía/gel incompatible con el periodo declarado del estudio). **Nunca** penaliza fechas recientes de exportación de CSV o compilación de PDF/DOCX. |
| `ING-11` (ORCID y presencia de afiliación) | Validación offline obligatoria de formato `0000-0000-0000-000X` y dígito verificador **ISO 7064 Mod 11-2**, más chequeo binario de presencia/ausencia de afiliación institucional en el encabezado (`ADVERTENCIA` si falta, sin evaluar jamás institución ni país). En `--online`, consulta `pub.orcid.org/v3.0/<orcid>` (y respaldo OpenAlex Authors): alerta `ADVERTENCIA` (`FALLO_METODOLOGICO_O_REPORTE`) si el ORCID devuelve `404` o está desactivado; **se abstiene** (`rules_not_verified`: `ORCID_PERFIL_PRIVADO`) si el nombre del perfil ORCID es privado; compara normalizando diacríticos, dobles apellidos hispanos/lusófonos, iniciales y campos `credit-name` + `other-names`, emitiendo `CRITICO` solo ante discrepancia inequívoca de apellidos completos (`token_overlap == 0` y similitud normalizada `< 0.50` contra todos los nombres registrados). |
| `REF-01a/b` (DOIs, artículos, libros, datasets y literatura gris) | Cascada determinística: (1) sintaxis DOI e ISBN-10/13 (dígito verificador) offline; (2) en `--online`, resolución DOI en **Crossref → OpenAlex → DataCite** (datasets/repositorios); (3) libros sin DOI por ISBN en **OpenLibrary / Crossref**; (4) referencias sin DOI/ISBN por título + primer autor + año en **Crossref + OpenAlex**; (5) coincidencia de metadatos (título $\ge 0{,}75$ y año $\pm 1$). **Política anti-sesgo:** solo un DOI sintácticamente válido con `404` en todas las agencias (sin coincidencia a distancia de edición $\le 2$) o un DOI que resuelve a otra obra (`REF-01b`) emite `CRITICO` + `COMPATIBLE_CON_MANIPULACION_O_FABRICACION`; las referencias sin DOI/ISBN no halladas (informes OMS/MINSAL, tesis, revistas locales SciELO/LILACS) emiten `ADVERTENCIA` (`FALLO_METODOLOGICO_O_REPORTE`) o `rules_not_verified` (`FUENTE_NO_INDEXADA_SIN_DOI`). |
| `REF-03` (Autocitación y coherencia) | Consulta el carril aislado de identidad (`ING-02`) comparando apellidos normalizados/ORCID del manuscrito contra la bibliografía; alerta `ADVERTENCIA` si la tasa de autocitación supera `35 %` con $\ge 10$ referencias totales. |
| `CLM-02a` / `CLM-02b` (Fidelidad cita–fuente OA) | `CLM-02a` (`DET`, `STABLE`): verifica citas textuales entrecomilladas ($\ge 6$ palabras, tolerando puntuación menor) y cifras/estadísticos ($N$, %, $p$, OR/HR) atribuidos a la cita contra el HTML/XML/PDF OA recuperado (o *abstract* abierto). `CLM-02b` (`HEUR`, `EXPERIMENTAL`, requiere `--enable-heuristics`): recupera los 2 pasajes más cercanos vía BM25 determinístico y alerta si la superposición léxica normalizada `< 0.15` o detecta inversión de polaridad/significancia, mostrando ambos pasajes lado a lado. |
| `CLM-06a` / `CLM-06b` (*In silico* vs. experimental real) | `CLM-06a` (`DET`, `STABLE`, `CRITICO`): Métodos declara exclusivamente simulación computacional, *docking* molecular, Monte Carlo o datos sintéticos, mientras Título/Resumen/Conclusiones afirman ensayo clínico, experimento *in vivo* o validación *wet-lab* real sin calificativos de simulación. `CLM-06b` (`HEUR`, `EXPERIMENTAL`, `ADVERTENCIA`, requiere `--enable-heuristics`): contradicciones semánticas sutiles. |
| `NUM-01` / `NUM-02` (GRIM / GRIMMER) | Escalas de ítems enteros con $N \le 100$ (2 decimales) o $N \le 10$ (1 decimal); redondeo *half-up* y *half-to-even* ($\pm 0{,}5 \times 10^{-d}$). **Abstención obligatoria** (`rules_not_verified`) si la variable es continua, si hay datos perdidos con $n$ efectivo incierto o si la media es ponderada/ajustada. `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` solo si hay $\ge 3$ fallos independientes. |
| `NUM-03` (`statcheck`) | $\alpha = 0{,}05$; tolerancia según decimales reportados; dos colas por defecto (verifica una cola si el texto indica *one-tailed* / *unilateral*); tolera corrección de Yates en $\chi^2$ y grados de libertad decimales de Welch-$t$; se abstiene si el tipo de prueba es ambiguo. |
| `NUM-05` (Coherencia de IC 95 %) | (a) Estimador puntual fuera del IC 95 % o IC que cruza el valor nulo reportado como significativo (o viceversa); (b) **simetría en escala logarítmica para razones** (`OR`, `RR`, `HR`: compara $\ln(\hat{\theta})$ contra $\frac{\ln(\text{LCL}) + \ln(\text{UCL})}{2}$ con tolerancia propagada de redondeo) y simetría lineal para diferencias (`MD`, $\beta$), absteniéndose si el texto declara IC exactos, de perfil de verosimilitud o *bootstrap* asimétrico. |
| `NUM-06` (Carlisle / dígitos) | `EXPERIMENTAL`, `ADVERTENCIA`, `FALLO_METODOLOGICO_O_REPORTE` cuando está aislado (corte $p < 0{,}001$ por $\chi^2$/Stouffer; mínimo $k \ge 10$ variables basales o $n \ge 50$). Solo se asocia a `COMPATIBLE_CON_MANIPULACION` en convergencia con otra señal `STABLE`. |
| `TAB-01` / `TAB-02` | `TAB-01`: 1–2 filas = `PROBABLE_ERROR_HONESTO`; bloques $\ge 3$ filas = `COMPATIBLE_CON_MANIPULACION_O_FABRICACION`. `TAB-02`: bloque $\ge 3$ filas $\times \ge 3$ columnas numéricas con $r \ge 0{,}999$ o desplazamiento $\pm \epsilon$ ($\epsilon \le 0{,}05$ del rango). |
| `TAB-05a` / `TAB-05b` / `TAB-05c` (Simulación encubierta) | **`TAB-05a` (`STABLE`, `CRITICO`):** detección AST en scripts adjuntos de generadores sintéticos (`np.random.*`, `random.*`, `scipy.stats.*.rvs`, `sklearn.datasets.make_*`, `faker`, R `rnorm`/`runif`/`rbinom`) aplicados a tablas de resultados cuando el manuscrito no declara simulación, *bootstrap* ni imputación.<br>**`TAB-05b` (`STABLE`, `CRITICO`):** precisión flotante $\ge 6$ decimales no nulos en $> 80\,\%$ de celdas de variables clínicas crudas de medición entera o baja resolución instrumental (excluyendo lista ampliada de columnas derivadas/calculadas: `z_`, `log_`, `ln_`, `norm_`, `std_`, `score`, `index`, `ratio`, `rate`, `pct`, `prop`, `bmi`, `imc`, `egfr`, `tfg`, `homa`, `delta`, `diff`, `mean`, `avg`, `sd`, `se`, `ci`, `pc1`, `age_years`, `time_`, `date`, `lat`, `lon`).<br>**`TAB-05c` (`EXPERIMENTAL`, `ADVERTENCIA`):** exceso combinado multi-columna de p-valores extremos de normalidad/ajuste tipo grilla cuantílica (múltiples columnas independientes con Shapiro-Wilk/KS $p > 0{,}995$ y prueba combinada ajustada $p_{\text{comb}} < 0{,}001$ sin atípicos/perdidos en $N \ge 50$; no se dispara sobre una columna aislada). |
| `IMG-01` / `IMG-02` / `IMG-04` / `IMG-06` | `IMG-01`: Hamming `dHash`/`pHash` $\le 4$ bits. `IMG-02`: ORB/SIFT con $\ge 20$ *inliers* RANSAC y `cv2.setRNGSeed(0)` aplicado **solo** a regiones raster fotográficas/microscopía/geles (excluyendo gráficos vectoriales/ejes/barras y miniaturas `< 100x100 px`). `IMG-04`: resolución `< 150` DPI o ancho `< 600` px. `IMG-06`: `ADVERTENCIA` + `NEUTRO_INFORMATIVO` / `FALLO_METODOLOGICO_O_REPORTE` por software gráfico en EXIF (nunca eleva a `ALTA_PRIORIDAD` por sí solo; solo escala si hay contradicción temporal imposible o convergencia con `IMG-01/02/03/07`). |
| `RED-02` (Restos de IA) | Detecta frases residuales de *prompt*/chat (*"As an AI language model"*, *"Regenerate response"*, *"Certainly! Here is..."*). **Excepción contextual:** si el manuscrito evalúa LLMs y la frase aparece dentro de citas textuales o tablas de ejemplos de salida, degrada a `NEUTRO_INFORMATIVO` / abstención. |
| `REP-05` (Sandbox) | Desactivado por defecto (`--run-sandbox`). Límites: `timeout = 30 s`, RAM `512 MB`, sin red, solo lectura sobre datos y escritura en temporal efímero `0700`. |

### 6.2 Protocolo de Benchmark *Gold Standard* y Suite Sintética de CI (`tests/benchmark_gold_standard/`)
Para controlar falsos positivos y falsos negativos de forma transparente y reproducible se separan explícitamente dos niveles de validación:
- **Suite sintética determinista de regresión para CI (`tests/benchmark_gold_standard/`):** contiene 5 casos sintéticos controlados (**4 controles negativos limpios** + **1 paquete positivo sintético defectuoso**) ejecutados en cada *push* por `.github/workflows/ci.yml` en Python 3.11 y 3.12. `run_benchmark.py` exige **0 % de falsos `CRITICO` en reglas `STABLE`** sobre los controles negativos y falla el CI con código de salida `1` si aparece cualquiera.
- **Evaluación empírica externa sobre artículos Open Access reales:** la tabla pública reproducible de los 30 DOIs Open Access de la Tanda 2 (serie de casos exploratoria por estrato, separada de la suite sintética de CI) y sus métricas pre/post calibración se documentan en [docs/validation/tanda2_30_oa_benchmark.md](../docs/validation/tanda2_30_oa_benchmark.md).
- **Meta de promoción de madurez (roadmap hacia estabilidad):** la meta de referencia para promover reglas de `EXPERIMENTAL` a `STABLE` tras validación externa ampliada es alcanzar $\ge 20$ controles negativos y $\ge 20$ controles positivos reales documentados con precisión $\ge 95\,\%$ y `0 %` de falsos `CRITICO` `STABLE`.

---

## 7. Catálogo completo de reglas (11 familias temáticas / 13 códigos `family`)

### Familia 1 — Gobernanza, ética, rigor metodológico, ceguera e identidad (`ING`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ING-01` | Clasificación del diseño (ECA, observacional, laboratorio, RS/metaanálisis, narrativa, cualitativo, reporte de caso CARE) | Capa 1 | `DET` | `STABLE` | `INFORMATIVO` | `NEUTRO_INFORMATIVO` |
| `ING-02` | Anonimización previa: remoción de autores, afiliaciones y país; extracción a carril aislado de identidad (usado solo por `ING-11` y `REF-03`) | Capa 1 | `DET` | `STABLE` | `INFORMATIVO` (interno) | `NEUTRO_INFORMATIVO` |
| `ING-03` | Declaración de comité de ética / número de aprobación y consentimiento informado | Capa 1 | `DET` | `STABLE` | `CRITICO` | `FALLO_METODOLOGICO_O_REPORTE` |
| `ING-04a` | Verificación de prerregistro (ClinicalTrials.gov v2, OSF, ISRCTN; sintaxis offline para PROSPERO) | Capas 1–3 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `ING-04b` | **Cambio de desenlace (*outcome switching*):** desenlace primario del prerregistro vs. manuscrito | Capas 1 y 3 | `DET` / `HEUR` | `EXPERIMENTAL` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `ING-05` | **Disponibilidad de datos, código y suplementos referenciados:** DOI en repositorio vs. *"previa solicitud"* y detección de anexos/tablas S1 mencionadas sin archivo en `--input` ni enlace/DOI válido | Capas 1–2 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `ING-06` | Auditoría de anonimización en microdatos clínicos (RUT chileno Módulo 11, DNI/SSN/MRN, correos, teléfonos, fechas exactas; siempre enmascarado en `evidence`) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `FALLO_METODOLOGICO_O_REPORTE` |
| `ING-07` | Financiamiento, conflictos de interés y roles CRediT | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `ING-08` | Declaración explícita de uso de IA generativa y validación humana aplicada | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `ING-09` | **Doble revisión independiente ciega y acuerdo inter-evaluador:** 2+ revisores ciegos, resolución de desacuerdos e índice ($\kappa$/$\alpha$/ICC) en RS/cualitativos; cegamiento y ocultamiento en ECA | Capa 1 | `DET` | `STABLE` | `CRITICO` / `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `ING-10` | **Cronología coherente:** contradicciones en dirección imposible entre ética, prerregistro, reclutamiento y fechas de captura (no penaliza exportación/compilación reciente) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (contradicción temporal imposible en captura) / `FALLO_METODOLOGICO_O_REPORTE` |
| `ING-11` | **Verificación de ORCID y presencia de afiliación en carril aislado:** checksum ISO 7064 Mod 11-2 offline, presencia binaria de afiliación y verificación ORCID/OpenAlex en `--online` con normalización hispana/iniciales y abstención ante perfiles privados | Capas 1 y 3–4 | `DET` | `STABLE` | `CRITICO` (suplantación inequívoca) / `ADVERTENCIA` (ORCID inválido/404 o afiliación ausente) | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (suplantación) / `FALLO_METODOLOGICO_O_REPORTE` / `PROBABLE_ERROR_HONESTO` |

### Familia 2 — Forense de imágenes y figuras (`IMG`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `IMG-01` | Duplicado exacto de figuras o subpaneles (`dHash`/`pHash`) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `PROBABLE_ERROR_HONESTO` (idéntico accidental) / `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (etiquetado en grupos distintos) |
| `IMG-02` | Duplicado transformado (rotación, espejo, recorte, brillo/contraste) con `OpenCV` ORB/SIFT (`cv2.setRNGSeed(0)`), restringido a regiones raster fotográficas/microscopía/geles | Capa 1 | `DET` | `STABLE` | `CRITICO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` |
| `IMG-03` | Clonado intra-imagen (*copy-move*) dentro de un mismo gel o microscopía | Capa 1 | `DET` | `EXPERIMENTAL` | `ADVERTENCIA` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` *(no dispara triage máximo por ser `EXPERIMENTAL`/`ADVERTENCIA`)* |
| `IMG-04` | Integridad visual básica: resolución mínima, unidades en ejes y barras de error | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `PROBABLE_ERROR_HONESTO` |
| `IMG-05` | Coherencia texto–figura y $N$ del pie vs. cuerpo | Capa 1 | `DET` | `EXPERIMENTAL` | `ADVERTENCIA` | `PROBABLE_ERROR_HONESTO` |
| `IMG-06` | Metadatos EXIF/XMP en imágenes crudas (software gráfico de maquetación o fechas incompatibles; nunca dispara `ALTA_PRIORIDAD` de forma aislada) | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` / `INFORMATIVO` | `NEUTRO_INFORMATIVO` (software de edición estándar) / `FALLO_METODOLOGICO_O_REPORTE` |
| `IMG-07` | **Empalmes en *Western blots* y geles:** líneas de corte o saltos abruptos de ruido de fondo | Capa 1 | `DET` | `EXPERIMENTAL` | `ADVERTENCIA` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` *(no dispara triage máximo por ser `EXPERIMENTAL`/`ADVERTENCIA`)* |

### Familia 3 — Integridad biomédica de laboratorio (`BIO`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `BIO-01` | Cruce de líneas celulares contra registro versionado de **ICLAC** | Capas 1 y 3 | `DET` | `STABLE` | `CRITICO` | `FALLO_METODOLOGICO_O_REPORTE` |
| `BIO-02` | Verificación básica de formato/coherencia de secuencias de nucleótidos/cebadores | Capas 1 y 4 | `DET` / `HEUR` | `EXPERIMENTAL` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |

### Familia 4 — Forense estadística, psicométrica y de síntesis (`NUM`, `PSI`, `SYN`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `NUM-01` | **GRIM:** consistencia aritmética de medias en escalas discretas enteras dado $N$ exacto (abstención si continua o con perdidos) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `PROBABLE_ERROR_HONESTO` (1–2 aislados) / `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (sistemático $\ge 3$) |
| `NUM-02` | **GRIMMER:** consistencia aritmética de DE dado $N$ exacto y media válida en GRIM | Capa 1 | `DET` | `STABLE` | `CRITICO` | `PROBABLE_ERROR_HONESTO` (1–2 aislados) / `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (sistemático $\ge 3$) |
| `NUM-03` | **Recálculo (`statcheck`):** recalcula $p$ desde $t$, $F$, $\chi^2$, $r$, $z$ y *gl* (tolerando Welch-$t$, Yates y una/dos colas) | Capa 1 | `DET` | `STABLE` | `CRITICO` (cambia decisión) / `ADVERTENCIA` | `PROBABLE_ERROR_HONESTO` (no cambia decisión) / `FALLO_METODOLOGICO_O_REPORTE` (cambia decisión) |
| `NUM-04` | Cuadratura de $n/N$, porcentajes y consistencia de $N$ entre secciones | Capa 1 | `DET` | `STABLE` | `CRITICO` | `PROBABLE_ERROR_HONESTO` (1 aislado) / `FALLO_METODOLOGICO_O_REPORTE` |
| `NUM-05` | **Coherencia y simetría de IC 95 %:** estimador fuera del IC, cruce del nulo contradictorio y simetría logarítmica para `OR`/`RR`/`HR` (o lineal para `MD`/`β`) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `FALLO_METODOLOGICO_O_REPORTE` |
| `NUM-06` | Uniformidad de últimos dígitos, rangos fisiológicos imposibles y tablas basales improbables (Carlisle) | Capa 1 | `DET` | `EXPERIMENTAL` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` (aislado) / `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (solo en convergencia) |
| `NUM-07` | Cálculo de potencia / justificación *a priori* de $N$ | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `NUM-08` | Reporte de tamaño del efecto ($d$, $r$, OR, RR, HR) junto a valores $p$ | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `PSI-01` | Confiabilidad muestral ($\alpha$ de Cronbach u $\omega$ de McDonald) en la propia muestra | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `SYN-01` | Posible doble conteo / sobreposición de cohortes en metaanálisis | Capas 1 y 4 | `DET` / `HEUR` | `EXPERIMENTAL` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `SYN-02` | Reporte explícito de heterogeneidad ($I^2$, $\tau^2$, $Q$) y sesgo de publicación | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |

### Familia 5 — Auditoría de tablas, microdatos y detección de simulación encubierta (`TAB`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `TAB-01` | Filas o bloques exactamente duplicados | Capa 1 | `DET` | `STABLE` | `CRITICO` | `PROBABLE_ERROR_HONESTO` (1–2 filas) / `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (bloques $\ge 3$ filas) |
| `TAB-02` | Duplicación difusa (bloques copiados con desplazamiento constante o ruido mínimo) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` |
| `TAB-03` | Contraste microdatos vs. tablas del manuscrito (recalcula $N$, medias, DE y medianas) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `FALLO_METODOLOGICO_O_REPORTE` |
| `TAB-04` | Valores centinela (`999`, `-99`, `888`) promediados como reales o varianza cero | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `PROBABLE_ERROR_HONESTO` |
| `TAB-05a` | **Simulación encubierta (AST en scripts):** detección en código adjunto de generadores sintéticos no declarados para tablas primarias | Capas 1–2 | `DET` | `STABLE` | `CRITICO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` |
| `TAB-05b` | **Simulación encubierta (precisión flotante):** $\ge 6$ decimales no nulos en $> 80\,\%$ de celdas de variables clínicas crudas de baja resolución (excluyendo columnas calculadas/derivadas) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` |
| `TAB-05c` | **Simulación encubierta (bondad de ajuste multi-columna):** exceso combinado de p-valores extremos tipo grilla cuantílica ($p_{\text{comb}} < 0{,}001$) sin atípicos/perdidos | Capa 1 | `DET` | `EXPERIMENTAL` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |

### Familia 6 — Referencias (artículos, libros, datasets) y detector contextual de "artículos zombies" (`REF`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `REF-01a` | **Existencia real de artículos, libros y datasets:** validación DOI/ISBN offline + cascada Crossref/OpenAlex/DataCite/OpenLibrary + búsqueda inversa sin DOI (política anti-sesgo para literatura gris/regional) | Capas 3–4 | `DET` | `STABLE` | `CRITICO` (DOI inexistente en todas las agencias) / `ADVERTENCIA` (sin DOI no hallado o errata menor) | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (DOI 404 sin errata cercana) / `FALLO_METODOLOGICO_O_REPORTE` (sin DOI no indexado) / `PROBABLE_ERROR_HONESTO` (errata $\le 2$) |
| `REF-01b` | **Coherencia de metadatos DOI/ISBN vs. cita:** título, primer autor y año resueltos en Crossref/OpenAlex/DataCite vs. bibliografía | Capas 3–4 | `DET` | `STABLE` | `CRITICO` (obra distinta) / `ADVERTENCIA` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` (obra distinta) / `PROBABLE_ERROR_HONESTO` |
| `REF-02a` | Cruce contra *Retraction Watch* (snapshot abierto vía Crossref): estado, fecha de retractación (vs. fecha del manuscrito) y motivo | Capas 3–4 | `DET` | `STABLE` | `CRITICO` (base) | `FALLO_METODOLOGICO_O_REPORTE` |
| `REF-02b` | **Análisis contextual de cita zombie ($\pm 2$ oraciones + tablas de inclusión):** (a) soporte afirmativo o inclusión en síntesis sin aviso → `CRITICO`; (b) crítica explícita mencionando retractación → `INFORMATIVO` (`NEUTRO_INFORMATIVO`); (c) contexto ambiguo → `ADVERTENCIA` (`HEUR`) | Capas 1 y 4 | `DET` / `HEUR` | `STABLE` | `CRITICO` / `ADVERTENCIA` / `INFORMATIVO` | `FALLO_METODOLOGICO_O_REPORTE` / `NEUTRO_INFORMATIVO` |
| `REF-02c` | **Linaje bibliográfico de segundo grado (`--trace-zombie-lineage`, opt-in, desactivada por defecto):** rastrea cadenas `Manuscrito -> B -> R` reutilizando `message.reference[].DOI` ya resuelto en Crossref (0 peticiones HTTP extra, tope `ref_02c.max_secondary_refs_per_b: 200`) y cruzándolo en memoria contra el índice *Retraction Watch* activo (excluye `REINSTATED` y `CORRECTION` puro; clasifica `POST_RETRACTACION_EN_B`, `PRE_RETRACTACION_SIN_CORRECCION_EN_B` con `years_uncorrected_since_retraction`, `PRE_RETRACTACION_CON_CORRECCION_EN_B` y `FECHA_INDETERMINADA`; destaca síntesis/guías clínicas) | Capas 3–4 | `DET` | `EXPERIMENTAL` | `INFORMATIVO` | `NEUTRO_INFORMATIVO` |
| `REF-03` | Coherencia cita–bibliografía y tasa extrema de autocitación (`> 35 %` con $\ge 10$ refs, vía carril aislado `ING-02`) | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `PROBABLE_ERROR_HONESTO` |

> **Alcance y limitaciones de `REF-02c` (`--trace-zombie-lineage`):** Regla estrictamente *opt-in* (cuando está desactivada se registra en `rules_not_applicable`; si se activa en `--offline` se registra en `rules_not_verified`). Reutiliza únicamente los DOIs secundarios presentes en el metadato Crossref de cada referencia citada `B` sin descargar el texto completo de `B`; por ello se emite siempre como `INFORMATIVO` (`EXPERIMENTAL`, `NEUTRO_INFORMATIVO`, `human_review_required=True`) con redacción objetiva (`META-04`), ya que requiere revisión humana para confirmar si las conclusiones de `B` dependen del trabajo retractado `R` o si lo citaron críticamente.

### Familia 7 — Afirmaciones, verificación en texto completo OA y engaño *in silico* (`CLM`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CLM-01` | **Afirmaciones empíricas sin cita:** cifras, prevalencias, eficacia clínica o consensos sin referencia asociada | Capa 1 | `DET` | `EXPERIMENTAL` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `CLM-02a` | **Verificación objetiva cita–fuente (`--verify-citations-fulltext`):** contrasta citas textuales entrecomilladas, cifras/estadísticos atribuidos y modelo experimental (*in vitro*/animal vs. clínico) contra HTML/XML/PDF OA recuperado (o *abstract* abierto) | Capas 1 y 4 | `DET` | `STABLE` | `CRITICO` (cita literal inventada o cifra falsificada) / `ADVERTENCIA` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` / `FALLO_METODOLOGICO_O_REPORTE` |
| `CLM-02b` | **Verificación heurística de parafraseos (`--verify-citations-fulltext` + `--enable-heuristics`):** pasajes más cercanos vía BM25 lado a lado para verificación humana | Capas 1 y 4 | `HEUR` | `EXPERIMENTAL` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `CLM-03` | ***Spin* y saltos causales:** verbos causales fuertes en diseños transversales/correlacionales/narrativos | Capa 1 | `DET` / `HEUR` | `EXPERIMENTAL` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `CLM-04` | **Estándar SANRA:** estrategia de búsqueda, rango temporal, discusión de evidencia contradictoria/limitaciones | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `CLM-05` | Citación secundaria (*"citado en"*) y afirmaciones centrales sin DOI o prensa no científica | Capas 1 y 3 | `DET` | `STABLE` | `ADVERTENCIA` | `PROBABLE_ERROR_HONESTO` |
| `CLM-06a` | **Discrepancia *in silico* vs. experimental real (determinística):** Métodos declara simulación/*docking*/Monte Carlo/sintéticos mientras Título/Resumen/Conclusiones afirman ensayo clínico o experimento *in vivo*/*wet-lab* real | Capa 1 | `DET` | `STABLE` | `CRITICO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` |
| `CLM-06b` | **Discrepancia *in silico* vs. experimental real (heurística, `--enable-heuristics`):** ambigüedad o exageración implícita de validez experimental | Capa 1 | `HEUR` | `EXPERIMENTAL` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |

### Familia 8 — Redacción científica y huella de *paper mills* (`RED`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `RED-01` | Diccionario versionado de ***tortured phrases*** (coincidencia con límites de palabra) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` |
| `RED-02` | Restos de generación por IA sin editar (con excepción contextual para citas textuales en estudios que evalúan LLMs) | Capa 1 | `DET` | `STABLE` | `CRITICO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` |
| `RED-03` | Coherencia estructural contra guías CONSORT, PRISMA, STROBE, CARE o SANRA según `ING-01` | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `RED-04` | Abreviaturas sin definir, mezcla inconsistente de unidades y contradicciones Resumen vs. Resultados | Capa 1 | `DET` | `STABLE` | `ADVERTENCIA` | `PROBABLE_ERROR_HONESTO` |

### Familia 9 — Reproducibilidad del estudio, código y búsquedas (`REP`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `REP-01` | **PRISMA-S y booleanos:** cadena literal, bases, fecha exacta, filtros y sintaxis válida | Capa 1 | `DET` | `STABLE` | `CRITICO` (en RS/Metaanálisis) / `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `REP-02` | Paquete de datos FAIR: crudos vs. resumidos, *codebook* y `README` | Capas 1–2 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `REP-03` | Scripts adjuntos: entorno congelado, semilla fija, `UTF-8` y ausencia de rutas locales absolutas | Capas 1–2 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `REP-04` | Permanencia (DOI en Zenodo/OSF/Figshare) y licencias compatibles (no `CC-BY` para código ni `CC-BY-ND`) | Capas 2–3 | `DET` | `STABLE` | `ADVERTENCIA` | `FALLO_METODOLOGICO_O_REPORTE` |
| `REP-05` | Ejecución opcional (`--run-sandbox`) en subproceso aislado para verificar reproducción sin errores | Capa 2 | `DET` | `STABLE` | `ADVERTENCIA` / `INFORMATIVO` | `FALLO_METODOLOGICO_O_REPORTE` |

### Familia 10 — Seguridad anti-evasión, privacidad y ciberseguridad defensiva (`SEC`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SEC-01` | Texto blanco/invisible (`Tr=3`, `< 2 pt`), capas ocultas (OCG), *prompt injection* y tablas pegadas como imagen | Capa 1 | `DET` | `STABLE` | `CRITICO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` |
| `SEC-02` | Bloqueo de fuga de texto inédito/PII, política de egreso en 2 niveles (HTTPS obligatorio) y bloqueo anti-SSRF por salto de redirección (`ipaddress.is_global`) | Interna | `DET` | `STABLE` | `INFORMATIVO` (interno) | `NEUTRO_INFORMATIVO` |
| `SEC-03` | Cero retención a nivel del sistema de archivos y borrado garantizado de directorios temporales `0700` en `finally` | Interna | `DET` | `STABLE` | `INFORMATIVO` (interno) | `NEUTRO_INFORMATIVO` |
| `SEC-04` | Endurecimiento contra archivos hostiles: `defusedxml` (anti-XXE), anti-*zip bomb*, anti-*path traversal*, detección de `/JavaScript`/`/OpenAction`/`vbaProject.bin` y saneamiento anti-*CSV formula injection* | Capa 1 | `DET` | `STABLE` | `CRITICO` (payload activo detectado) / `INFORMATIVO` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` / `NEUTRO_INFORMATIVO` |
| `SEC-05` | Escape estricto anti-XSS y cabeceras `Content-Security-Policy` diferenciadas para `reporte_autor.html` y `web_pwa/` | Interna | `DET` | `STABLE` | `INFORMATIVO` (interno) | `NEUTRO_INFORMATIVO` |

### Familia 11 — Trazabilidad y gobernanza del propio filtro (`META`)

| Código | Regla | Capa | Certeza | Madurez | Severidad | Patrón por defecto |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `META-01` | Manifiesto reproducible obligatorio (`audit_manifest.json`) con entorno, CPU/cores, `UTF-8`, UTC, SHA-256, `config_sha256` y versiones de catálogos | Interna | `DET` | `STABLE` | `INFORMATIVO` (interno) | `NEUTRO_INFORMATIVO` |
| `META-02` | Separación estricta `DET` vs. `HEUR`, `STABLE` vs. `EXPERIMENTAL` y `pattern_class` en JSON y HTML | Interna | `DET` | `STABLE` | `INFORMATIVO` (interno) | `NEUTRO_INFORMATIVO` |
| `META-03` | Bloque fijo **"Qué NO pudo verificar esta auditoría"** (`rules_not_verified` + `rules_not_applicable`) | Interna | `DET` | `STABLE` | `INFORMATIVO` (interno) | `NEUTRO_INFORMATIVO` |
| `META-04` | Verificación automática de integridad de entrada (SHA-256 inmutable pre/post corrida) y ausencia de reescrituras/correcciones en salidas | Interna | `DET` | `STABLE` | `INFORMATIVO` (interno) | `NEUTRO_INFORMATIVO` |
| `META-05` | `diff` automático entre reenvíos (`resubmission_diff.json`) usando `finding_id` canónico estable | Interna | `DET` | `STABLE` | `INFORMATIVO` | `NEUTRO_INFORMATIVO` |

---

## 8. Plan de implementación y perfiles de distribución

El proyecto se construye en **3 bloques cohesivos**:

1. **Bloque 1 — Núcleo + Empaquetado + Ciberseguridad/Privacidad + Matriz de Aplicabilidad (incl. CARE) + Pre-ficha + ORCID/Afiliación/Suplementos/PII + Referencias + Estadística/Tablas (`v0.1.0` → `v0.2.0`):**
   - `pyproject.toml`, `src/health_audit/` (`models.py`, `manifest.py`, `cli.py` con subcomandos `run` y `mail`), `config/default_thresholds.yaml`, `ingest/` (adaptador PDF compatible con Pyodide, DOCX con `defusedxml`, soporte `es`/`en`, anti-*zip bomb*/*path traversal*/SSRF por salto de redirección, detección de PDF escaneado, abstención segura, `ING-01..11`, `SEC-01..05`), `checks/appraisal.py` + plantillas YAML (incluyendo `jbi_case_report.yaml`), `references.py` (`REF-01a/b`, `REF-02a/b`, `REF-03` vía carril aislado), `statistics.py` (`NUM-01..08` con simetría log IC 95 %, `PSI-01`, `SYN-01..02`), `tabular.py` (`TAB-01..04`, `TAB-05a/b/c`), `reporting/builder.py`, `reporting/mailer.py`, documentación de gobernanza/seguridad y batería `pytest` + `test_determinism.py` + `test_security.py` + esqueleto de `tests/benchmark_gold_standard/`.
2. **Bloque 2 — Scraping Ético OA (HTML/PDF Nivel 2) y Verificación de Afirmaciones + Forense Visual + Biomedicina + Reproducibilidad + Redacción (`v0.3.0` → `v0.5.0`):**
   - `ingest/oa_scraper.py` (Europe PMC JATS XML, Unpaywall/OpenAlex OA HTML y PDF con `robots.txt`, anti-SSRF por salto de redirección, tope `--max-source-mb` y borrado temporal), `claims.py` (`CLM-01`, `CLM-02a/b`, `CLM-03..05`, `CLM-06a/b`), `images.py` (`IMG-01..07` con `opencv-python-headless`, `cv2.setRNGSeed(0)` y filtro anti-gráficos), `biomed.py` (`BIO-01..02`), `reproducibility.py` (`REP-01..05` con sandbox opt-in), `writing.py` (`RED-01..04` con excepción contextual LLM) y evaluación de precisión/sensibilidad sobre el benchmark *Gold Standard*.
3. **Bloque 3 — Empaquetado $0 Multiplataforma (`v1.0.0`):**
   - **Perfil `Desktop-Full`:** GitHub Actions (`ci.yml` + `release.yml` con `pip-audit` y checksums SHA-256) compilando ejecutables con PyInstaller para Windows/macOS/Linux (todas las 11 familias, incluido OpenCV, PyMuPDF, scraping OA y `--run-sandbox`).
   - **Perfil `PWA-Core` (`web_pwa/` en GitHub Pages):** Aplicación 100 % estática ejecutando el wheel de `health_audit` en el navegador vía **Pyodide (WebAssembly)** con *zero-upload* y CSP específica para WASM (`script-src 'self' 'wasm-unsafe-eval'`). Ejecuta las reglas puras en Python (`ING`, `NUM`, `PSI`, `SYN`, `TAB`, `REF`, `CLM`, `RED`, `REP-01..04`, `SEC`, `META`, `BIO` y `appraisal`), dejando `IMG-02/03/07` (OpenCV pesado), `--verify-citations-fulltext` (limitado por CORS en navegador) y `REP-05` marcados en `rules_not_verified` con aviso de usar el ejecutable de escritorio.

---

## 9. Prompt maestro para el Bloque 1

```text
Lee completo `specs/00_MASTER_SPEC.md` (`v1.6.0`). Estás ejecutando el **Bloque 1** completo (hitos `v0.1.0` + `v0.2.0`) en Python 3.11+ en modo ingeniería rigurosa, segura y verificable.

Construye de forma limpia, modular y 100 % determinística:
1. Estructura completa del repositorio, empaquetado PEP 621 y gobernanza/seguridad:
   - `pyproject.toml` (paquete `src/health_audit/`, entrypoint `health-audit = "health_audit.cli:main"`, extras opcionales `[desktop]` y `[dev]`), `LICENSE` (MIT estándar con cláusula AS IS), `LICENSE-DOCS-DATA.md` (CC-BY 4.0 con avisos de catálogos terceros), `DISCLAIMER.md`, `CITATION.cff` (ORCID `0009-0004-7046-5564`, versión `0.2.0`), `.zenodo.json`, `docs/SOFTWARE_MANAGEMENT_PLAN.md`, `docs/SECURITY_AND_PRIVACY.md`, `docs/TAXONOMIA_SEVERIDAD.md`, `src/health_audit/config/default_thresholds.yaml`, `src/health_audit/resources/catalog_manifest.json`, `requirements.txt` (incluyendo `defusedxml`), `environment.yml` y `README.md`.
2. Núcleo, contratos y CLI (`src/health_audit/models.py`, `manifest.py`, `cli.py`):
   - Esquemas tipados para `Finding` (13 códigos `family`, `finding_id` canónico estable entre reenvíos con Unicode NFC y redondeo fijo, `maturity`: `STABLE` | `EXPERIMENTAL`, `pattern_class`: `PROBABLE_ERROR_HONESTO` | `FALLO_METODOLOGICO_O_REPORTE` | `COMPATIBLE_CON_MANIPULACION_O_FABRICACION` | `NEUTRO_INFORMATIVO`, y evidencia literal verificable sin PII crudo), `AuditManifest` (con `run_id` incluyendo `config_sha256` y `catalog_manifest_sha256`, verificación SHA-256 pre/post `META-04`, `rules_executed`, `rules_passed`, `rules_not_applicable`, `rules_not_verified`, `appraisal_prefill`, `catalog_versions` y triage donde solo `STABLE` + `CRITICO` pueden disparar `ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD`) y `ResubmissionDiff`.
   - CLI `health-audit run` y `health-audit mail` implementando exactamente los flags y exit codes (`0`, `1`, `2`, `3`) de la Sección 4.
   - Prohibido usar `random`, `uuid4`, `np.random`, `set`/`os.listdir` sin `sorted()` o `hash()` nativo; orden de salida estrictamente determinístico.
3. Ingesta segura, privacidad, ciberseguridad, matriz de aplicabilidad (incl. CARE), ORCID/afiliación, suplementos y gobernanza (`src/health_audit/ingest/`, `checks/governance.py`):
   - Lectura endurecida con adaptador PDF (`PyMuPDF` si está disponible, fallback puro Python `pypdf`/`pdfminer.six`), DOCX (`defusedxml`), TXT/MD; anti-XXE, anti-zip-bomb, anti-path-traversal, detección de `/JavaScript`/`/OpenAction`/`vbaProject.bin`, saneamiento anti-CSV formula injection, soporte español/inglés, normalización de `,` vs. `.`, detección de PDF escaneado `< 50` caracteres/página -> `rules_not_verified` y abstención segura ante ambigüedad.
   - `SEC-01..05`: detector anti-evasión, política de egreso en 2 niveles con HTTPS obligatorio y validador anti-SSRF por cada salto de redirección (`allow_redirects=False` + `ipaddress.is_global`), directorios temporales `0700` con limpieza en `finally`.
   - `ING-01..11`: matriz de aplicabilidad de 7 diseños (incl. `Reporte de caso / CARE`), `ING-05` detectando suplementos/anexos referenciados ausentes, `ING-06` con validación RUT chileno Módulo 11 y enmascaramiento de PII, `ING-10` solo ante contradicciones en dirección imposible, `ING-02` con carril aislado compartido para `ING-11` y `REF-03`, y `ING-11` con ISO 7064 Mod 11-2, normalización hispana/iniciales, `credit-name`/`other-names` y abstención ante perfiles ORCID privados.
4. Pre-ficha asistida de evaluación crítica enrutada por contexto (`src/health_audit/checks/appraisal.py` + `resources/appraisal_checklists/`):
   - Plantillas YAML modulares (`jbi_rct.yaml`, `jbi_observational.yaml`, `jbi_sr.yaml`, `jbi_qualitative.yaml`, `jbi_case_report.yaml`, `mqs.yaml`, `rob2.yaml`, `amstar2.yaml`, `nos.yaml`, `sanra.yaml`) con carga diferida exclusiva según `ING-01` o `--appraisal-scale`, separando `OBJETIVO_TEXTUAL` de `JUICIO_HUMANO` sin puntajes automáticos ni impacto en triage.
5. Referencias (artículos, libros, datasets, literatura gris) y detector contextual de artículos zombies (`src/health_audit/checks/references.py`):
   - `REF-01a/b` con política anti-sesgo (DOI 404 en todas las agencias -> `CRITICO`; referencias sin DOI no indexadas -> `ADVERTENCIA`/`rules_not_verified`), cascada Crossref/OpenAlex/DataCite/OpenLibrary y mocks offline en tests.
   - `REF-02a/b` (cruce temporal + análisis contextual ±2 oraciones y tablas) y `REF-03` (autocitación `> 35 %` con `>= 10` refs desde el carril aislado `ING-02`).
6. Forense estadística, psicométrica, tabular y simulación encubierta (`src/health_audit/checks/statistics.py`, `tabular.py`):
   - Implementar todos los umbrales y abstenciones exactas de la Sección 6.1: `NUM-01..08` (incl. simetría logarítmica de IC 95 % para `OR`/`RR`/`HR` en `NUM-05`), `PSI-01`, `SYN-01..02`, `TAB-01..04` y `TAB-05a/b/c` (AST en scripts, precisión flotante con lista ampliada de columnas derivadas y GoF multi-columna `EXPERIMENTAL`).
7. Reporte seguro y correo (`src/health_audit/reporting/builder.py`, `mailer.py`):
   - `reporte_autor.html` autocontenido con escape HTML estricto anti-XSS, cabecera CSP `default-src 'none'; style-src 'unsafe-inline'; img-src data:;`, separación visual `DET`/`HEUR`, `STABLE`/`EXPERIMENTAL` y por `pattern_class`, Pre-ficha de evaluación crítica, bloque "Qué NO pudo verificar esta auditoría", exención de responsabilidad y recuadro de citación listo para *Métodos*. Verificación `META-04` sin reescritura ni correcciones.
   - `mailer.py` invocable vía `health-audit mail` en modo `--dry-run` por defecto generando `email_draft.txt`.
8. Batería de pruebas obligatoria (`tests/`):
   - `test_determinism.py` (AST check sin módulos aleatorios/`hash()`/`listdir` sin orden + salidas idénticas byte a byte en dos corridas con `--fixed-timestamp`).
   - `test_security.py` (egreso 2 niveles, bloqueo anti-SSRF con redirecciones 302 e IPv4-mapped IPv6 `::ffff:127.0.0.1`, rechazo de XXE/path-traversal/zip-bomb, detección de `/JavaScript` y `vbaProject.bin`, saneamiento anti-CSV formula injection, escape XSS en `reporte_autor.html`, ausencia de PII crudo y limpieza de temporales).
   - Fixtures limpios (ECA, RS con cita retractada contextualizada, Narrativa, Reporte de caso CARE, autores con doble apellido hispano y columnas `imc`/`egfr`), fixture de **error honesto**, fixture de **manipulación/simulación encubierta** (script con `np.random`, ORCID con checksum inválido, suplemento referenciado ausente, RUT sin anonimizar, DOI 404 en todas las agencias e IC 95 % asimétrico), más esqueleto ejecutable de `tests/benchmark_gold_standard/`.
   - Ejecuta `pytest -v` y reporta el resultado exacto de todas las pruebas antes de finalizar.
```
