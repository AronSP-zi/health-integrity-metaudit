# Suite Sintética Determinista de Regresión para CI (*Gold Standard* mínimo)

Este directorio contiene la **suite sintética determinista de regresión para CI** de `health-integrity-metaudit` (ejecutada automáticamente en `.github/workflows/ci.yml` en Python 3.11 y 3.12).

- **Alcance:** 5 casos sintéticos controlados almacenados en `tests/fixtures/` (**4 controles negativos limpios** + **1 paquete positivo sintético defectuoso**).
- **Compuerta de CI:** `run_benchmark.py` verifica que los 4 controles negativos produzcan `0` hallazgos `CRITICO` en reglas `STABLE` (si aparece alguno, termina con código de salida `1` y falla el CI) y mide precisión/sensibilidad sobre el paquete positivo sintético.
- **Separación metodológica:** esta suite sintética de CI es independiente de la validación empírica externa realizada sobre artículos reales de Acceso Abierto. Para consultar los 30 DOIs públicos Open Access auditados y las métricas empíricas reproducibles post-calibración, ver [docs/validation/tanda2_30_oa_benchmark.md](../../docs/validation/tanda2_30_oa_benchmark.md).

## Ejecución local
```bash
python tests/benchmark_gold_standard/run_benchmark.py
```
