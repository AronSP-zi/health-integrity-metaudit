# Política de Seguridad y Privacidad / Security & Privacy Policy

## Versiones soportadas / Supported Versions

| Versión / Version | Soporte de seguridad / Security Support |
| :--- | :--- |
| `1.0.x` | Soportada / Supported |
| `< 1.0.0` | No soportada / Not supported |

---

## Reporte responsable de vulnerabilidades / Responsible Vulnerability Disclosure

Si detectas una vulnerabilidad de seguridad (p. ej. evasión de anti-SSRF, XXE, *path traversal*, inyección XSS en reportes HTML o ejecución no autorizada), **no abras un issue público ni publiques *exploits***.

Repórtala de forma privada mediante **GitHub Security Advisories** (*Repository -> Security -> Advisories -> Report a vulnerability*) incluyendo:
1. Descripción clara del vector y versión afectada (`health-audit --version`).
2. Pasos de reproducción usando **exclusivamente archivos sintéticos mínimos**.
3. Impacto estimado y mitigación sugerida (si aplica).

> If you discover a security vulnerability, please **do not open a public GitHub issue**. Report it privately via **GitHub Security Advisories** (*Security -> Advisories -> Report a vulnerability*) using minimal synthetic reproduction inputs only.

---

## Garantías de privacidad y seguridad del paquete / Privacy & Security Guarantees

- **Modo `--offline` por defecto (`SEC-02`):** el CLI no realiza ninguna conexión saliente salvo que el usuario habilite explícitamente `--online`. La versión web (`web_pwa/`, perfil `PWA-Core`) se ejecuta 100 % en el navegador mediante Pyodide/WASM (*zero-upload*, sin envío de archivos a servidores).
- **Cero envío de manuscritos a terceros:** incluso en modo `--online`, nunca se sube el texto completo ni los archivos del manuscrito a APIs externas; solo se consultan metadatos estructurados (DOIs, ISBNs, ORCIDs, registros públicos) contra una *allowlist* estricta Nivel 1 por HTTPS (`verify=True`).
- **Defensa en profundidad (`SEC-01..05`):** protección anti-SSRF por cada salto de redirección (`ipaddress.is_global`), descarga por streaming con corte temprano (`max_bytes`), parseo XML endurecido contra XXE (`defusedxml`), protección contra *zip bombs*, *path traversal*, `/JavaScript`/`/Launch`/`/AA` en catálogo, páginas y `/Annots` de PDF, macros VBA y *CSV formula injection*, limpieza garantizada de temporales con permisos `0700`, escape anti-XSS y CSP estricta (`default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'`) en `reporte_autor.html`.
- **Protección de PII (`ING-02`, `ING-06`, `SEC-05`):** redacción consistente de identificadores personales (correos, teléfonos, RUT chileno Módulo 11, bloques de autoría/afiliación) en el texto anonimizado y en todas las secciones (`anonymized_sections`) para que ningún dato personal sin redactar aparezca en los reportes generados.
- **Aislamiento real a nivel de SO para `--run-sandbox` (`REP-05`):** `--run-sandbox` aplica límites *best-effort* en subproceso sin aislamiento de kernel. Para ejecutar scripts de terceros no confiables con aislamiento real a nivel de SO, utiliza el [`Dockerfile`](Dockerfile) no-root incluido:

```bash
docker build -t health-integrity-metaudit .
docker run --rm --network=none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=256m \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --pids-limit=128 --memory=1g --cpus=1 \
  -v "$(pwd)/envio:/input:ro" -v "$(pwd)/audit_output:/output:rw" \
  health-integrity-metaudit run --input /input --out /output --offline --run-sandbox
```

---

## Regla estricta de confidencialidad para usuarios / User Confidentiality Rule

**Nunca adjuntes manuscritos confidenciales en revisión por pares, PDFs protegidos por derechos de autor, bases de datos clínicas ni datos personales reales (PII) en issues, discusiones o pull requests públicos de GitHub.**

Para reportar fallos de parseo o falsos positivos/negativos, utiliza siempre un archivo sintético mínimo y anonimizado que reproduzca únicamente el patrón técnico.

> **Never attach confidential peer-review manuscripts, copyrighted PDFs, clinical datasets, or real personally identifiable information (PII) to public GitHub issues or pull requests.** Always provide minimal anonymized synthetic examples.
