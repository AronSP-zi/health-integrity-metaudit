# Validación Empírica — Tanda 2 (30 DOIs Open Access reales)

Este documento publica la tabla reproducible de los **30 artículos científicos Open Access legales** (ciencias de la salud: cáncer y Alzheimer/neurociencia) evaluados en la **Tanda 2** de validación empírica de `health-integrity-metaudit` (`v1.0.0`, modo `--online`).

Por cumplimiento de derechos de autor e higiene del repositorio, no se distribuyen los archivos PDF; cualquier tercero puede descargar legalmente cada PDF Open Access a partir de su DOI público (PubMed Central / editorial OA) y reproducir la auditoría mediante:

```bash
health-audit run --input <articulo.pdf> --out <carpeta_salida>/ --online
```

> **Separación respecto al CI:** esta validación empírica externa sobre PDFs reales es independiente de la suite sintética determinista de regresión de CI ([tests/benchmark_gold_standard/README.md](../../tests/benchmark_gold_standard/README.md)).

## 1. Resumen de métricas (Antes vs. Después de la micro-calibración)

> **Nota estadística sobre el alcance muestral:** Los estratos problemáticos (`n = 5` artículos por categoría: `retracted_img`, `iclac` y `cites_retracted`) constituyen una **serie de casos exploratoria** para pruebas de humo/calibración y **no** representan una estimación de sensibilidad (*recall*) poblacional generalizable.

| Métrica | Corrida en frío (pre-calibración) | Corrida post-calibración (`v1.0.0`) |
| :--- | :---: | :---: |
| **Artículos completados sin timeout** | 25 / 30 (5 timeouts) | **30 / 30 (0 timeouts)** |
| **Tiempo mediano / máximo por PDF (`--online`)** | 115,9 s / 233,5 s | **35,6 s / 101,0 s** |
| **Limpios (`clean`, n=15) con `ING-03` `CRITICO`** | 8 / 15 | **4 / 15** |
| **Limpios (`clean`, n=15) con `exit=3`** | 4 / 15 *(sobre 12 completados)* | **6 / 15** *(ver notas de desglose abajo)* |
| **Detección `REF-02a` en serie `retracted_img` (n=5)** | 2 / 5 | **5 / 5** |
| **Señal forense `IMG-02/03/07` en serie `retracted_img` (n=5)** | 4 / 5 | **4 / 5** |
| **Detección `BIO-01` en serie `iclac` (n=5)** | 5 / 5 | **5 / 5** |
| **Detección `REF-02a/b` en serie `cites_retracted` (n=5)** | 2 / 5 | **5 / 5** |

### Notas transparentes sobre la cohorte `clean` (n = 15)
- **Hallazgos reales inesperados en artículos no retractados:** `clean_05`, `clean_12` y `clean_15` citan en su bibliografía artículos retractados reales verificados vía Crossref (`REF-02a` / `REF-02b`).
- **Artículos limpios con `0 CRITICO` y `exit=2` (`clean_07`, `clean_08`, `clean_14`):** terminaron en `exit=2` (`REVISION_METODOLOGICA_REQUERIDA`) únicamente por advertencias metodológicas/de reporte (`ING-05` suplementos no adjuntos en `--input`, `ING-07` conflictos de interés, `ING-08` declaración de IA generativa y `RED-04` siglas sin definir; adicionalmente `CLM-04`/`RED-03` en `clean_07` e `ING-11` afiliación en `clean_14`), con **0 hallazgos `CRITICO`**.
- **Ruido residual honestamente observado (`exit=3` en 6/15 limpios):** los 6 casos `exit=3` en `clean` provienen de `REF-01a/b` por DOIs truncados/partidos o metadatos divergentes al parsear el PDF —en particular `clean_13` disparó `REF-01a` (HTTP 404 en Crossref/OpenAlex/DataCite) debido al DOI truncado `10.1186/1757-2215` al partirse en la maquetación del PDF (`clean_02`, `clean_03`, `clean_06`, `clean_10`, `clean_13`)—, una acción/objeto activo en PDF editorial (`clean_04`: `SEC-04`), un `ING-09` (`clean_02`), y duplicación exacta de paneles/elementos en `clean_10` (`IMG-01`). Por esta razón el paquete declara explícitamente estado **`Development Status :: 4 - Beta`** y requiere revisión humana de todo hallazgo.

## 2. Tabla pública reproducible de los 30 DOIs (resultados post-calibración)

En la columna `hallazgos_clave` se listan los códigos `CRITICO` detectados y las advertencias forenses/bibliográficas relevantes marcadas con `(ADV)`.

| `case_id` | `doi` | `editorial` | `cohorte` | `exit_code` | `criticos` | `hallazgos_clave` |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `clean_01` | `10.1371/journal.pmed.1004661` | PLOS | `clean` | `2` | 1 | `ING-03` |
| `clean_02` | `10.1371/journal.pone.0314365` | PLOS | `clean` | `3` | 2 | `ING-09`, `REF-01a` |
| `clean_03` | `10.1371/journal.pone.0328136` | PLOS | `clean` | `3` | 4 | `REF-01a`, `REF-01b×3` |
| `clean_04` | `10.3389/fonc.2024.1402483` | Frontiers | `clean` | `3` | 1 | `SEC-04` |
| `clean_05` | `10.3389/fonc.2025.1583295` | Frontiers | `clean` | `2` | 1 | `REF-02a` |
| `clean_06` | `10.3389/fcogn.2024.1369538` | Frontiers | `clean` | `3` | 3 | `ING-03`, `REF-01a×2` |
| `clean_07` | `10.3390/inorganics13060177` | MDPI | `clean` | `2` | 0 | — |
| `clean_08` | `10.3390/cells14080612` | MDPI | `clean` | `2` | 0 | — |
| `clean_09` | `10.3390/nu17203218` | MDPI | `clean` | `2` | 0 | `IMG-03(ADV)×2` |
| `clean_10` | `10.7554/elife.90192` | eLife | `clean` | `3` | 5 | `IMG-01×3`, `ING-03`, `REF-01b` |
| `clean_11` | `10.7554/elife.102274.3` | eLife | `clean` | `2` | 1 | `ING-03`, `IMG-03(ADV)` |
| `clean_12` | `10.7554/elife.99122.3` | eLife | `clean` | `2` | 1 | `REF-02a` |
| `clean_13` | `10.1371/journal.pone.0307178` | PLOS | `clean` | `3` | 1 | `REF-01a` |
| `clean_14` | `10.1371/journal.pone.0310530` | PLOS | `clean` | `2` | 0 | — |
| `clean_15` | `10.1371/journal.pone.0318185` | PLOS | `clean` | `2` | 0 | `IMG-03(ADV)`, `REF-02b(ADV)` |
| `cites_retracted_01` | `10.3389/fnut.2025.1725284` | Frontiers | `cites_retracted` | `3` | 2 | `REF-01a`, `REF-02a`, `IMG-03(ADV)×2` |
| `cites_retracted_02` | `10.3389/fneur.2024.1407785` | Frontiers | `cites_retracted` | `2` | 1 | `REF-02a` |
| `cites_retracted_03` | `10.3389/fcell.2023.1228679` | Frontiers | `cites_retracted` | `3` | 4 | `ING-03`, `REF-02a×3` |
| `cites_retracted_04` | `10.3389/fphar.2025.1537053` | Frontiers | `cites_retracted` | `2` | 1 | `REF-02a` |
| `cites_retracted_05` | `10.3389/fonc.2024.1397863` | Frontiers | `cites_retracted` | `3` | 6 | `ING-03`, `REF-01b×3`, `REF-02a×2`, `IMG-03(ADV)×2` |
| `retracted_img_01` | `10.1371/journal.pone.0279120` | PLOS | `retracted_img` | `3` | 1 | `REF-02a` |
| `retracted_img_02` | `10.1371/journal.pone.0272776` | PLOS | `retracted_img` | `3` | 3 | `BIO-01`, `REF-01a`, `REF-02a`, `IMG-03(ADV)`, `IMG-07(ADV)` |
| `retracted_img_03` | `10.1371/journal.pone.0247492` | PLOS | `retracted_img` | `3` | 2 | `REF-01a`, `REF-02a`, `IMG-03(ADV)×2`, `IMG-07(ADV)` |
| `retracted_img_04` | `10.1371/journal.pone.0225869` | PLOS | `retracted_img` | `3` | 3 | `BIO-01×2`, `REF-02a`, `IMG-03(ADV)×3`, `IMG-07(ADV)×3` |
| `retracted_img_05` | `10.1371/journal.pone.0261341` | PLOS | `retracted_img` | `3` | 2 | `IMG-02`, `REF-02a`, `IMG-03(ADV)×2`, `IMG-07(ADV)×2`, `REF-02b(ADV)×2` |
| `iclac_01` | `10.3389/fonc.2026.2012825` | Frontiers | `iclac` | `3` | 4 | `BIO-01×2`, `ING-03`, `REF-01a`, `IMG-07(ADV)` |
| `iclac_02` | `10.3389/fonc.2026.1973520` | Frontiers | `iclac` | `3` | 3 | `BIO-01×2`, `REF-01a` |
| `iclac_03` | `10.3389/fonc.2026.1918635` | Frontiers | `iclac` | `3` | 3 | `BIO-01×3`, `IMG-03(ADV)`, `IMG-07(ADV)` |
| `iclac_04` | `10.3389/fonc.2026.1874956` | Frontiers | `iclac` | `3` | 6 | `BIO-01`, `ING-03`, `REF-01a×3`, `REF-01b`, `IMG-03(ADV)` |
| `iclac_05` | `10.3389/fonc.2026.1959240` | Frontiers | `iclac` | `3` | 7 | `BIO-01×3`, `ING-03`, `REF-01a`, `REF-01b`, `REF-02a` |
