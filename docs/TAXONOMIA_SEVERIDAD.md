# Taxonomía de Severidad, Patrones, Madurez y Triage

## 1. Ejes ortogonales de clasificación
Cada hallazgo (`Finding`) se clasifica simultáneamente en cuatro dimensiones independientes:

1. **Certeza (`certainty`):**
   - `DET`: Resultado 100 % determinístico (aritmética, lógica, checksum, AST, API verificable).
   - `HEUR`: Análisis heurístico/semántico opcional (`--enable-heuristics`), siempre marcado con `human_review_required = True`.
2. **Madurez (`maturity`):**
   - `STABLE`: Regla validada con alta especificidad (meta >= 95 % de precisión y 0 % falsos `CRITICO` en el *Gold Standard*).
   - `EXPERIMENTAL`: Regla en calibración empírica; queda acotada a `ADVERTENCIA`, exige `human_review_required = True` y **nunca** dispara `ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD`.
3. **Severidad (`severity`):**
   - `CRITICO`: Inconsistencia aritmética/técnica grave, omisión ética crítica o señal forense de alta especificidad.
   - `ADVERTENCIA`: Desviación metodológica, omisión de reporte verificable o señal experimental.
   - `INFORMATIVO`: Metadatos de clasificación, trazabilidad interna o citas retractadas debidamente contextualizadas.
4. **Clasificación de patrón (`pattern_class`):**
   - `PROBABLE_ERROR_HONESTO`: Fallos aislados compatibles con descuido humano.
   - `FALLO_METODOLOGICO_O_REPORTE`: Omisiones graves de rigor, trazabilidad o reporte.
   - `COMPATIBLE_CON_MANIPULACION_O_FABRICACION`: Señales forenses de alta especificidad improbables por azar. **No constituye veredicto legal ni prueba de intención.**
   - `NEUTRO_INFORMATIVO`: Reservado a hallazgos informativos o internos sin carga de riesgo.

## 2. Regla de triage agregado y códigos de salida
| Triage | Condición exacta | Código de salida |
| :--- | :--- | :---: |
| `LIMPIO_O_MENOR` | Cero `CRITICO`, cero `FALLO_METODOLOGICO_O_REPORTE` y cero `COMPATIBLE_CON_MANIPULACION_O_FABRICACION`. | `0` |
| `REVISION_METODOLOGICA_REQUERIDA` | Al menos un `FALLO_METODOLOGICO_O_REPORTE`, o 1–2 `CRITICO` sin `COMPATIBLE_CON_MANIPULACION_O_FABRICACION`, o señales `EXPERIMENTAL`/`ADVERTENCIA` pendientes de revisión editorial. | `2` |
| `ALTA_PRIORIDAD_INVESTIGACION_INTEGRIDAD` | Al menos un hallazgo con `maturity == "STABLE"` **y** `severity == "CRITICO"` **y** `pattern_class == "COMPATIBLE_CON_MANIPULACION_O_FABRICACION"`, **o** convergencia de >= 3 hallazgos `CRITICO` independientes de reglas `STABLE`. | `3` |
| *(Error técnico)* | Archivo corrupto, ruta inexistente, exceso de `--max-size-mb`, bloqueo por `SEC-04` o error de configuración. | `1` |

## 3. Límites y abstención segura (*Fail-Safe Abstention*)
Cuando faltan datos indispensables (PDF escaneado `< 50` caracteres/página, perfil ORCID privado, fuente bajo paywall, variable continua o con datos perdidos para GRIM/GRIMMER, PROSPERO sin API pública), el filtro **no adivina ni penaliza**: registra la regla y el motivo exacto en `rules_not_verified`.
