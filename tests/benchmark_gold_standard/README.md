# Benchmark Gold Standard — Protocolo de Validación Empírica

Este directorio implementa el protocolo definido en la Sección 6.2 de `specs/00_MASTER_SPEC.md` (`v1.6.0`):

- **Controles negativos (meta: 20 artículos reales limpios):** Meta obligatoria `0 %` de falsos `CRITICO` en reglas `STABLE`.
- **Controles positivos (meta: 20 casos reales documentados):** Cálculo de precisión y sensibilidad (*recall*) por familia.
- **Promoción de madurez:** Solo las reglas con precisión `>= 95 %` sobre el *Gold Standard* pueden promocionarse de `EXPERIMENTAL` a `STABLE`.

## Ejecución
```bash
python tests/benchmark_gold_standard/run_benchmark.py
```
