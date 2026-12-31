# Seguridad y Privacidad — Health Integrity Metaudit

## 1. Modelo de amenazas y principios defensivos
Todo manuscrito, archivo suplementario (PDF, DOCX, CSV, TSV, XLSX, scripts) y documento descargado en modo OA se considera **entrada potencialmente hostil**.

### Amenazas mitigadas (`SEC-01..05`)
1. **Evasión y manipulación de texto (`SEC-01`):** Detección de texto blanco/invisible (`color == #FFFFFF`, tamaño `< 2 pt`, modo de renderizado PDF `Tr=3`), capas ocultas (OCG), inyección de instrucciones (*prompt injection*) y tablas incrustadas como imagen.
2. **Exfiltración de manuscritos inéditos y SSRF (`SEC-02`):**
   - Operación `--offline` por defecto; jamás se envía texto del manuscrito, microdatos ni PII a servicios externos.
   - En `--online` rige una **política de egreso en 2 niveles** con TLS verificado (`verify=True`) y `allow_redirects=False` (máximo 5 saltos manuales):
     - *Nivel 1:* *Allowlist* cerrada de APIs académicas públicas (Crossref, OpenAlex, DataCite, NCBI E-utilities, ORCID, ClinicalTrials.gov, OSF, OpenLibrary, Unpaywall, Europe PMC, PMC, Zenodo, Figshare).
     - *Nivel 2 (`--verify-citations-fulltext`):* Exclusivamente URLs HTTPS de acceso abierto legal devueltas por Europe PMC, Unpaywall u OpenAlex `best_oa_location`.
   - **Anti-SSRF en cada salto:** Resolución DNS previa (`AF_INET`/`AF_INET6`) exigiendo `ipaddress.ip_address(ip).is_global` en **todas** las direcciones resueltas (bloquea loopback, RFC1918, link-local, `0.0.0.0/8`, CGNAT `100.64.0.0/10`, multicast, `::1`, `fc00::/7`, `fe80::/10` e IPv4 mapeadas en IPv6 `::ffff:127.0.0.1`).
3. **Retención de temporales (`SEC-03`):** Todo archivo temporal se crea en un directorio efímero con permisos `0700` y se elimina en un bloque `finally` (incluyendo manejo de `SIGINT`/`SIGTERM`). Esto garantiza cero retención a nivel del sistema de archivos del sistema operativo (sin prometer borrado físico criptográfico sobre almacenamiento SSD/COW).
4. **Archivos hostiles (`SEC-04`):**
   - `defusedxml` obligatorio para cualquier parseo XML/DOCX (anti-XXE y anti-*billion laughs*).
   - Protección anti-*zip bomb* (ratio de compresión `<= 100:1`, tamaño descomprimido máximo `200 MB`).
   - Bloqueo de *path traversal* (`../`, rutas absolutas y enlaces simbólicos fuera de raíz).
   - Detección de contenido activo en PDF (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`) y macros VBA en Office (`vbaProject.bin`).
   - Saneamiento anti-*CSV formula injection* (prefijos `=`, `+`, `-`, `@`, `\t`, `\r`).
5. **Seguridad de salida y cadena de suministro (`SEC-05`):**
   - Escape HTML estricto anti-XSS en todos los valores dinámicos de `reporte_autor.html`.
   - Cabecera CSP en `reporte_autor.html`: `default-src 'none'; style-src 'unsafe-inline'; img-src data:;`.
   - Cabecera CSP en `web_pwa/`: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none';`.

## 2. Privacidad de datos clínicos (GDPR, HIPAA y Ley 21.719 de Chile)
- **Detección de PII en microdatos (`ING-06`):** Verifica tablas y anexos en busca de RUT chileno válido (Módulo 11), DNI/SSN/MRN, correos electrónicos, números telefónicos y fechas exactas de nacimiento/ingreso.
- **Cero exposición de PII en reportes:** Ningún hallazgo ni log almacena valores PII crudos; toda evidencia en `ING-06` enmascara el valor (ej. `12.***.***-*`, `p***@***.cl`).
- **Auditoría ciega (`ING-02`):** Los nombres de autores, afiliaciones y países se extraen a un carril aislado (usado solo por `ING-11` y `REF-03`) antes de ejecutar el motor forense.
