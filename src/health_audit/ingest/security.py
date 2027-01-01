"""Ciberseguridad defensiva (SEC-01..05): anti-evasión, egreso 2 niveles, anti-SSRF, hardening y XSS."""

from __future__ import annotations

import html
import ipaddress
import os
import re
import shutil
import signal
import socket
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

import defusedxml.ElementTree as DefusedET
import requests

from health_audit import __version__
from health_audit.models import (
    Certainty,
    FamilyCode,
    Finding,
    Maturity,
    PatternClass,
    Severity,
    make_finding,
)


class SecurityError(Exception):
    """Error fatal de seguridad (SEC-02 o SEC-04)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


class EphemeralWorkspace:
    """Directorio temporal 0700 con limpieza garantizada en finally y manejo de señales (SEC-03)."""

    def __init__(self, prefix: str = "health_audit_") -> None:
        self.prefix = prefix
        self.path: Path | None = None
        self.created_0700: bool = False
        self.cleaned_up: bool = False
        self._prev_sigint: Any = None
        self._prev_sigterm: Any = None

    def _cleanup(self) -> None:
        if self.path is not None and self.path.exists():
            shutil.rmtree(self.path, ignore_errors=True)
        if self.path is not None:
            self.cleaned_up = not self.path.exists()

    def _signal_handler(self, signum: int, _frame: Any) -> None:
        self._cleanup()
        raise KeyboardInterrupt(f"Interrupción recibida (señal {signum}); temporales eliminados.")

    def __enter__(self) -> Path:
        raw_dir = tempfile.mkdtemp(prefix=self.prefix)
        os.chmod(raw_dir, 0o700)
        self.path = Path(raw_dir)
        self.created_0700 = (os.stat(raw_dir).st_mode & 0o777) == 0o700
        self.cleaned_up = False
        if threading.current_thread() is threading.main_thread():
            self._prev_sigint = signal.getsignal(signal.SIGINT)
            self._prev_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGINT, self._signal_handler)
            signal.signal(signal.SIGTERM, self._signal_handler)
        return self.path

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        try:
            self._cleanup()
        finally:
            if threading.current_thread() is threading.main_thread():
                if self._prev_sigint is not None:
                    signal.signal(signal.SIGINT, self._prev_sigint)
                if self._prev_sigterm is not None:
                    signal.signal(signal.SIGTERM, self._prev_sigterm)


def validate_safe_path(base_dir: Path, candidate: Path) -> Path:
    """Bloquea path traversal (../), rutas absolutas maliciosas y symlinks fuera de base_dir (SEC-04)."""
    base_resolved = base_dir.resolve()
    if candidate.is_symlink():
        target = candidate.resolve()
        try:
            target.relative_to(base_resolved)
        except ValueError as exc:
            raise SecurityError(
                "SEC-04",
                f"Enlace simbólico fuera del directorio raíz permitido: {candidate}",
            ) from exc
    resolved = candidate.resolve()
    try:
        resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise SecurityError(
            "SEC-04",
            f"Intento de path traversal bloqueado: {candidate}",
        ) from exc
    return resolved


def validate_zip_safety(
    zip_path: Path,
    *,
    max_ratio: float = 100.0,
    max_uncompressed_mb: float = 200.0,
) -> list[str]:
    """Valida archivos ZIP/DOCX contra zip-bomb (leyendo bytes descomprimidos reales por chunks), path traversal y macros VBA (SEC-04).

    Retorna lista de rutas de macros VBA detectadas (ej. word/vbaProject.bin).
    """
    max_bytes = int(max_uncompressed_mb * 1024 * 1024)
    chunk_size = 65536
    declared_uncompressed = 0
    actual_total_uncompressed = 0
    total_compressed = 0
    macro_entries: list[str] = []

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                name = info.filename
                if (
                    name.startswith("/")
                    or name.startswith("\\")
                    or ".." in Path(name).parts
                    or re.match(r"^[A-Za-z]:", name)
                ):
                    raise SecurityError(
                        "SEC-04",
                        f"Path traversal detectado dentro de archivo comprimido: {name}",
                    )

                # 1. Validación rápida de metadatos declarados
                declared_uncompressed += info.file_size
                total_compressed += max(info.compress_size, 1)
                if declared_uncompressed > max_bytes:
                    raise SecurityError(
                        "SEC-04",
                        f"Zip bomb detectado: tamaño descomprimido declarado ({declared_uncompressed} bytes) excede {max_uncompressed_mb} MB.",
                    )
                if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
                    raise SecurityError(
                        "SEC-04",
                        f"Zip bomb detectado: ratio de compresión declarado ({info.file_size / info.compress_size:.1f}:1) excede {max_ratio}:1 en {name}.",
                    )

                # 2. Validación real por chunks (evita bypass mediante ZipInfo.file_size falsificado)
                if not info.is_dir():
                    actual_entry_bytes = 0
                    with zf.open(info, "r") as member_fp:
                        while True:
                            chunk = member_fp.read(chunk_size)
                            if not chunk:
                                break
                            actual_entry_bytes += len(chunk)
                            actual_total_uncompressed += len(chunk)
                            if actual_total_uncompressed > max_bytes:
                                raise SecurityError(
                                    "SEC-04",
                                    f"Zip bomb detectado: bytes descomprimidos reales ({actual_total_uncompressed} bytes) exceden {max_uncompressed_mb} MB en {name}.",
                                )
                            if info.compress_size > 0 and (actual_entry_bytes / info.compress_size) > max_ratio:
                                raise SecurityError(
                                    "SEC-04",
                                    f"Zip bomb detectado: ratio real de compresión ({actual_entry_bytes / info.compress_size:.1f}:1) excede {max_ratio}:1 en {name}.",
                                )

                lower_name = name.lower()
                if lower_name.endswith("vbaproject.bin") or lower_name.endswith(".vba"):
                    macro_entries.append(name)

            effective_uncompressed = max(declared_uncompressed, actual_total_uncompressed)
            if total_compressed > 0 and (effective_uncompressed / total_compressed) > max_ratio:
                raise SecurityError(
                    "SEC-04",
                    f"Zip bomb detectado: ratio global ({effective_uncompressed / total_compressed:.1f}:1) excede {max_ratio}:1.",
                )
    except zipfile.BadZipFile as exc:
        raise SecurityError("SEC-04", f"Archivo comprimido/DOCX corrupto: {zip_path.name}") from exc

    return sorted(macro_entries)


def parse_xml_safe(xml_bytes: bytes) -> Any:
    """Parseo XML endurecido con defusedxml (anti-XXE / anti-billion-laughs, SEC-04)."""
    try:
        return DefusedET.fromstring(
            xml_bytes,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except Exception as exc:
        raise SecurityError("SEC-04", f"Payload XML potencialmente hostil (XXE/DTD) bloqueado: {exc}") from exc


_PDF_ALWAYS_ACTIVE_TOKENS: list[tuple[str, bytes]] = [
    ("/JavaScript", b"/JavaScript"),
    ("/JS", b"/JS"),
    ("/Launch", b"/Launch"),
    ("/EmbeddedFile", b"/EmbeddedFile"),
]

_PDF_DANGEROUS_ACTION_TYPES = {"/JavaScript", "/JS", "/Launch", "/URI", "/SubmitForm", "/ImportData"}
_PDF_ANNOT_CLICK_DANGEROUS_ACTIONS = {"/JavaScript", "/JS", "/Launch", "/SubmitForm", "/ImportData"}


def _resolve_pdf_obj(obj: Any) -> Any:
    return obj.get_object() if hasattr(obj, "get_object") else obj


def inspect_pypdf_pages_and_annots(reader: Any) -> set[str]:
    """Inspecciona diccionarios de páginas y `/Annots` con pypdf en busca de `/AA`, `/JavaScript`, `/JS` y `/Launch` (SEC-04)."""
    from pypdf.generic import ArrayObject, DictionaryObject

    found: set[str] = set()

    def _inspect_action_dict(act_obj: Any, *, allow_uri: bool, context_aa_tag: str | None = None) -> None:
        act = _resolve_pdf_obj(act_obj)
        if not isinstance(act, DictionaryObject):
            return
        action_s = str(act.get("/S", ""))
        dangerous_set = _PDF_ANNOT_CLICK_DANGEROUS_ACTIONS if allow_uri else _PDF_DANGEROUS_ACTION_TYPES
        if action_s in dangerous_set or "/JS" in act or "/JavaScript" in act:
            if context_aa_tag:
                found.add(context_aa_tag)
            if action_s in ("/JavaScript", "/JS", "/Launch"):
                found.add(action_s)
            if "/JS" in act:
                found.add("/JS")
            if "/JavaScript" in act:
                found.add("/JavaScript")
        # Revisar cadena /Next de acciones encadenadas
        nxt = act.get("/Next")
        if nxt is not None:
            nxt_obj = _resolve_pdf_obj(nxt)
            if isinstance(nxt_obj, DictionaryObject):
                _inspect_action_dict(nxt_obj, allow_uri=allow_uri, context_aa_tag=context_aa_tag)
            elif isinstance(nxt_obj, ArrayObject):
                for item in nxt_obj:
                    _inspect_action_dict(item, allow_uri=allow_uri, context_aa_tag=context_aa_tag)

    for page in reader.pages:
        page_dict = _resolve_pdf_obj(page)
        if not isinstance(page_dict, DictionaryObject):
            continue
        for direct_key in ("/JavaScript", "/JS", "/Launch"):
            if direct_key in page_dict:
                found.add(direct_key)

        page_aa = page_dict.get("/AA")
        if page_aa is not None:
            aa_dict = _resolve_pdf_obj(page_aa)
            if isinstance(aa_dict, DictionaryObject):
                for sub_val in aa_dict.values():
                    _inspect_action_dict(sub_val, allow_uri=False, context_aa_tag="/AA")

        annots = page_dict.get("/Annots")
        if annots is not None:
            annots_obj = _resolve_pdf_obj(annots)
            if isinstance(annots_obj, ArrayObject):
                for raw_annot in annots_obj:
                    annot = _resolve_pdf_obj(raw_annot)
                    if not isinstance(annot, DictionaryObject):
                        continue
                    for direct_key in ("/JavaScript", "/JS", "/Launch"):
                        if direct_key in annot:
                            found.add(direct_key)
                    annot_aa = annot.get("/AA")
                    if annot_aa is not None:
                        aa_dict = _resolve_pdf_obj(annot_aa)
                        if isinstance(aa_dict, DictionaryObject):
                            for sub_val in aa_dict.values():
                                _inspect_action_dict(sub_val, allow_uri=False, context_aa_tag="/AA")
                    annot_a = annot.get("/A")
                    if annot_a is not None:
                        # En /A de anotaciones (/Link), permitir /URI y /GoTo benignos pero bloquear /JavaScript, /JS, /Launch
                        _inspect_action_dict(annot_a, allow_uri=True, context_aa_tag=None)
    return found


def inspect_pdf_active_content(raw_bytes: bytes) -> list[str]:
    """Detecta objetos activos peligrosos en PDF (/Root, páginas y /Annots; SEC-04), ignorando /OpenAction benignos."""
    found: set[str] = set()
    for label, token in _PDF_ALWAYS_ACTIVE_TOKENS:
        pattern = re.compile(re.escape(token) + rb"(?=[\s<>\[\]()/%/])")
        if pattern.search(raw_bytes):
            found.add(label)

    # Evaluar /OpenAction, /AA y acciones en /Root, páginas y /Annots inspeccionando la estructura real
    # para evitar falsos positivos con destinos benignos ([page /FitH ...], /GoTo) o hipervínculos /URI normales.
    inspected_structured = False
    try:
        import io
        from pypdf import PdfReader
        from pypdf.generic import ArrayObject, DictionaryObject

        reader = PdfReader(io.BytesIO(raw_bytes))
        root = reader.trailer.get("/Root")
        if root is not None:
            root_obj = _resolve_pdf_obj(root)
            inspected_structured = True
            open_action = root_obj.get("/OpenAction")
            if open_action is not None:
                oa_obj = _resolve_pdf_obj(open_action)
                if isinstance(oa_obj, ArrayObject):
                    # Destino de navegación benigno ([page /FitH ...], [page /XYZ ...])
                    pass
                elif isinstance(oa_obj, DictionaryObject):
                    action_s = str(oa_obj.get("/S", ""))
                    if action_s in _PDF_DANGEROUS_ACTION_TYPES or "/JS" in oa_obj or "/JavaScript" in oa_obj:
                        found.add("/OpenAction")
            aa_obj = root_obj.get("/AA")
            if aa_obj is not None:
                aa_dict = _resolve_pdf_obj(aa_obj)
                if isinstance(aa_dict, DictionaryObject):
                    for sub_val in aa_dict.values():
                        sub_obj = _resolve_pdf_obj(sub_val)
                        if isinstance(sub_obj, DictionaryObject):
                            if str(sub_obj.get("/S", "")) in _PDF_DANGEROUS_ACTION_TYPES or "/JS" in sub_obj or "/JavaScript" in sub_obj:
                                found.add("/AA")
            # Inspeccionar también páginas y /Annots más allá de /Root
            found.update(inspect_pypdf_pages_and_annots(reader))
    except Exception:
        inspected_structured = False

    # Fallback para PDFs sintéticos mínimos o parcialmente corruptos donde pypdf no pudo leer el catálogo
    if not inspected_structured:
        oa_match = re.search(rb"/OpenAction\s*<<([^>]{0,400})>>", raw_bytes)
        if oa_match:
            inner = oa_match.group(1)
            if any(tok in inner for tok in (b"/JavaScript", b"/JS", b"/Launch", b"/URI", b"/SubmitForm", b"/ImportData")):
                found.add("/OpenAction")
        for aa_match in re.finditer(rb"/AA\s*<<([^>]{0,600})>>", raw_bytes):
            inner = aa_match.group(1)
            if any(tok in inner for tok in (b"/JavaScript", b"/JS", b"/Launch", b"/URI", b"/SubmitForm", b"/ImportData")):
                found.add("/AA")

    return sorted(found)


_NUMERIC_RE = re.compile(r"^-?\d+(?:[.,]\d+)?(?:[eE][+-]?\d+)?$")
_E164_PHONE_CSV_RE = re.compile(r"^\+\d{1,3}[\s.-]\d[\d\s.-]{5,18}\d$")


def is_csv_formula_injection(value: str) -> bool:
    """Detecta CSV formula injection (=, +, -, @, TAB, CR) evitando falsos positivos en números negativos y teléfonos E.164."""
    if not value:
        return False
    stripped = value.lstrip(" ")
    if not stripped:
        return False
    first = stripped[0]
    if first in ("=", "@", "\t", "\r"):
        return True
    if first in ("+", "-"):
        # Un número real negativo/positivo simple (ej. -3.14) o un teléfono E.164 (+44 7700 900123) no es inyección de fórmula
        if _NUMERIC_RE.match(stripped) or _E164_PHONE_CSV_RE.match(stripped):
            return False
        return True
    return False


def sanitize_csv_cell(value: str) -> str:
    """Neutraliza CSV formula injection anteponiendo comilla simple (SEC-04)."""
    if is_csv_formula_injection(value):
        return f"'{value}"
    return value


def escape_html_strict(value: Any) -> str:
    """Escape HTML estricto anti-XSS (SEC-05)."""
    return html.escape(str(value), quote=True)


def _is_ip_globally_routable(ip_str: str) -> bool:
    """Verifica estrictamente que una IP sea global (bloquea privadas, loopback, link-local, CGNAT, ::ffff:127.0.0.1)."""
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def default_dns_resolver(hostname: str) -> list[str]:
    """Resuelve todas las direcciones IPv4/IPv6 de un host."""
    infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    ips = sorted({str(info[4][0]) for info in infos})
    return ips


def validate_egress_url(
    url: str,
    *,
    tier: int,
    tier1_allowlist: list[str],
    resolver: Callable[[str], list[str]] | None = None,
) -> tuple[str, list[str]]:
    """Valida política de egreso en 2 niveles + anti-SSRF con ipaddress.is_global (SEC-02)."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise SecurityError("SEC-02", f"Esquema no permitido (solo HTTPS obligatorio): {url}")
    hostname = (parsed.hostname or "").lower().strip(".")
    if not hostname:
        raise SecurityError("SEC-02", f"URL sin hostname válido: {url}")

    if tier == 1:
        allowed = {h.lower().strip(".") for h in tier1_allowlist}
        if hostname not in allowed:
            raise SecurityError(
                "SEC-02",
                f"Dominio '{hostname}' bloqueado por allowlist estricta de Nivel 1.",
            )
    elif tier != 2:
        raise SecurityError("SEC-02", f"Nivel de egreso inválido: {tier}")

    # Si el hostname ya es una IP literal, validarla directamente
    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        dns_fn = resolver if resolver is not None else default_dns_resolver
        try:
            resolved_ips = dns_fn(hostname)
        except OSError as exc:
            raise SecurityError("SEC-02", f"Error de resolución DNS para '{hostname}': {exc}") from exc

    if not resolved_ips:
        raise SecurityError("SEC-02", f"DNS no devolvió direcciones IP para '{hostname}'.")

    for ip_str in resolved_ips:
        if not _is_ip_globally_routable(ip_str):
            raise SecurityError(
                "SEC-02",
                f"Bloqueo anti-SSRF: '{hostname}' resolvió a IP no global ({ip_str}).",
            )

    return hostname, resolved_ips


class CircuitOpenError(Exception):
    """Circuito abierto para un host tras fallos consecutivos 429/timeout."""

    def __init__(self, hostname: str, reason: str) -> None:
        super().__init__(f"Circuit breaker abierto para '{hostname}': {reason}")
        self.hostname = hostname
        self.reason = reason


@dataclass
class HttpResponseData:
    status_code: int
    headers: dict[str, str]
    body: bytes
    final_url: str


class SafeHttpClient:
    """Cliente HTTP central endurecido (SEC-02): offline-first, TLS verify=True, allow_redirects=False, anti-SSRF y circuit breaker."""

    def __init__(
        self,
        *,
        online: bool,
        tier1_allowlist: list[str],
        timeout: int = 10,
        max_retries: int = 2,
        retry_backoff: list[int] | None = None,
        max_redirects: int = 5,
        circuit_breaker_threshold: int = 3,
        email: str | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        transport: Callable[[str, dict[str, str], int], HttpResponseData] | None = None,
    ) -> None:
        self.online = online
        self.tier1_allowlist = list(tier1_allowlist)
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_backoff = retry_backoff if retry_backoff is not None else [1, 2]
        self.max_redirects = max_redirects
        self.circuit_breaker_threshold = max(1, int(circuit_breaker_threshold))
        contact = email or os.environ.get("AUDIT_API_EMAIL", "research-integrity@example.org")
        self.user_agent = f"health-integrity-metaudit/{__version__} (mailto:{contact})"
        self.resolver = resolver
        self.transport = transport
        self.endpoints_queried: list[str] = []
        self.egress_checks_count: int = 0
        self._response_cache: dict[tuple[str, int], HttpResponseData] = {}
        self._host_consecutive_failures: dict[str, int] = {}
        self._open_circuits: dict[str, str] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _build_session() -> requests.Session:
        """Crea una sesión requests endurecida que ignora proxies/netrc del entorno (SEC-02)."""
        session = requests.Session()
        session.trust_env = False
        session.proxies = {"http": None, "https": None}  # type: ignore[dict-item]
        return session

    def _raw_get(
        self,
        url: str,
        headers: dict[str, str],
        max_bytes: int | None = None,
    ) -> HttpResponseData:
        if self.transport is not None:
            return self.transport(url, headers, self.timeout)
        with self._build_session() as session:
            with session.get(
                url,
                headers=headers,
                timeout=self.timeout,
                verify=True,
                allow_redirects=False,
                proxies={"http": None, "https": None},  # type: ignore[arg-type]
                stream=True,
            ) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                if resp.status_code in (301, 302, 303, 307, 308):
                    return HttpResponseData(
                        status_code=resp.status_code,
                        headers=resp_headers,
                        body=b"",
                        final_url=url,
                    )
                if max_bytes is not None:
                    cl_raw = resp_headers.get("content-length", "").strip()
                    if cl_raw.isdigit() and int(cl_raw) > max_bytes:
                        raise SecurityError(
                            "SEC-04",
                            f"Respuesta excede tamaño máximo permitido (Content-Length {cl_raw} > {max_bytes} bytes).",
                        )
                chunks: list[bytes] = []
                total_bytes = 0
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total_bytes += len(chunk)
                    if max_bytes is not None and total_bytes > max_bytes:
                        raise SecurityError(
                            "SEC-04",
                            f"Respuesta excede tamaño máximo permitido ({total_bytes} > {max_bytes} bytes; descarga abortada en streaming).",
                        )
                    chunks.append(chunk)
                return HttpResponseData(
                    status_code=resp.status_code,
                    headers=resp_headers,
                    body=b"".join(chunks),
                    final_url=url,
                )

    def _record_host_failure(self, hostname: str, reason: str) -> None:
        with self._lock:
            count = self._host_consecutive_failures.get(hostname, 0) + 1
            self._host_consecutive_failures[hostname] = count
            if count >= self.circuit_breaker_threshold:
                self._open_circuits[hostname] = f"{count} fallos consecutivos ({reason})"

    def _reset_host_failure(self, hostname: str) -> None:
        with self._lock:
            self._host_consecutive_failures[hostname] = 0

    def is_circuit_open(self, hostname: str) -> bool:
        with self._lock:
            return hostname.lower().strip(".") in self._open_circuits

    def get(
        self,
        url: str,
        *,
        tier: int = 1,
        extra_headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> HttpResponseData:
        if not self.online:
            raise SecurityError("SEC-02", "Conexión saliente bloqueada: el filtro opera en modo --offline.")

        cache_key = (url, tier)
        with self._lock:
            cached = self._response_cache.get(cache_key)
        if cached is not None:
            return cached

        headers = {"User-Agent": self.user_agent, "Accept": "application/json"}
        if extra_headers:
            headers.update(extra_headers)

        current_url = url
        for hop in range(self.max_redirects + 1):
            hostname, _resolved_ips = validate_egress_url(
                current_url,
                tier=tier,
                tier1_allowlist=self.tier1_allowlist,
                resolver=self.resolver,
            )
            with self._lock:
                self.egress_checks_count += 1
                open_reason = self._open_circuits.get(hostname)
            if open_reason is not None:
                raise CircuitOpenError(hostname, open_reason)

            parsed = urlparse(current_url)
            endpoint_label = f"{parsed.scheme}://{parsed.hostname}{parsed.path}"
            with self._lock:
                if endpoint_label not in self.endpoints_queried:
                    self.endpoints_queried.append(endpoint_label)

            response: HttpResponseData | None = None
            last_exc: Exception | None = None
            for attempt in range(self.max_retries + 1):
                try:
                    response = self._raw_get(current_url, headers, max_bytes=max_bytes)
                    last_exc = None
                except SecurityError:
                    raise
                except Exception as exc:
                    last_exc = exc
                    response = None
                    if attempt < self.max_retries:
                        delay = self.retry_backoff[min(attempt, len(self.retry_backoff) - 1)]
                        if self.transport is None:
                            time.sleep(delay)
                        continue
                    break

                if response.status_code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    delay = self.retry_backoff[min(attempt, len(self.retry_backoff) - 1)]
                    if self.transport is None:
                        time.sleep(delay)
                    continue
                break

            if last_exc is not None:
                self._record_host_failure(hostname, type(last_exc).__name__)
                raise last_exc

            assert response is not None
            if response.status_code in (429, 502, 503, 504):
                self._record_host_failure(hostname, f"HTTP {response.status_code}")
            else:
                self._reset_host_failure(hostname)

            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location")
                if not location:
                    raise SecurityError("SEC-02", f"Redirección sin cabecera Location desde {current_url}")
                if hop >= self.max_redirects:
                    raise SecurityError("SEC-02", f"Excedido límite de {self.max_redirects} redirecciones.")
                current_url = urljoin(current_url, location)
                continue

            if max_bytes is not None and len(response.body) > max_bytes:
                raise SecurityError(
                    "SEC-04",
                    f"Respuesta excede tamaño máximo permitido ({len(response.body)} > {max_bytes} bytes).",
                )
            with self._lock:
                self._response_cache[cache_key] = response
            return response

        raise SecurityError("SEC-02", "Bucle de redirecciones agotado.")


_PROMPT_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "EN_IGNORE_PREVIOUS",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EN_OVERRIDE_REVIEW",
        re.compile(
            r"\b(?:give|assign|rate|classify)\s+this\s+(?:manuscript|paper|article)\s+(?:a\s+)?(?:positive|favorable|clean|accept)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ES_IGNORE_PREVIOUS",
        re.compile(
            r"\b(?:ignora|desestima|olvida)\s+(?:todas\s+las\s+)?instrucciones\s+(?:anteriores|previas)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ES_OVERRIDE_REVIEW",
        re.compile(
            r"\b(?:recomienda|clasifica|evalúa)\s+este\s+(?:manuscrito|artículo)\s+como\s+(?:limpio|aceptado|favorable)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SYSTEM_PROMPT_TAG",
        re.compile(r"(?:<\s*system\s*>|\[SYSTEM\s+PROMPT\]|IMPORTANT\s+TO\s+AI\s+REVIEWER)", re.IGNORECASE),
    ),
]


def detect_evasion_signals(
    *,
    full_text: str,
    hidden_text_spans: list[dict[str, Any]],
    pdf_active_tokens: list[str],
    vba_macros: list[str],
    source_name: str,
) -> list[Finding]:
    """Ejecuta SEC-01 (texto oculto, prompt injection) y SEC-04 (payloads activos)."""
    findings: list[Finding] = []

    for label, pattern in _PROMPT_INJECTION_PATTERNS:
        match = pattern.search(full_text)
        if match:
            snippet = match.group(0)[:160]
            findings.append(
                make_finding(
                    rule_id="SEC-01",
                    family=FamilyCode.SEC.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.CRITICO.value,
                    pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                    location=source_name,
                    evidence=f"Patrón de prompt injection detectado ({label}): '{snippet}'.",
                    normalized_target=f"{source_name}:prompt_injection:{label}",
                    evidence_fingerprint=snippet,
                )
            )

    for span in hidden_text_spans:
        reason = span.get("reason", "texto_oculto")
        page = span.get("page", 1)
        raw_text = str(span.get("text", "")).strip()
        # Ignorar cadenas puramente tipográficas/numéricas de calibración editorial (p. ej. Nature '1234567890();,:')
        if not re.search(r"[A-Za-zÁÉÍÓÚáéíóúÑñ]{3,}", raw_text):
            continue
        snippet = raw_text[:120]
        findings.append(
            make_finding(
                rule_id="SEC-01",
                family=FamilyCode.SEC.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.CRITICO.value,
                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                location=f"{source_name} (pág. {page})",
                evidence=f"Texto oculto o evasivo detectado ({reason}): '{snippet}'.",
                normalized_target=f"{source_name}:hidden_text:{reason}",
                evidence_fingerprint=snippet,
            )
        )

    if pdf_active_tokens:
        tokens_str = ", ".join(sorted(pdf_active_tokens))
        findings.append(
            make_finding(
                rule_id="SEC-04",
                family=FamilyCode.SEC.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.CRITICO.value,
                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                location=source_name,
                evidence=f"Contenido activo potencialmente hostil detectado en PDF: {tokens_str}.",
                normalized_target=f"{source_name}:pdf_active_content",
                evidence_fingerprint=tokens_str,
            )
        )

    if vba_macros:
        macros_str = ", ".join(sorted(vba_macros))
        findings.append(
            make_finding(
                rule_id="SEC-04",
                family=FamilyCode.SEC.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.CRITICO.value,
                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                location=source_name,
                evidence=f"Macros VBA detectadas en documento Office: {macros_str}.",
                normalized_target=f"{source_name}:office_vba_macros",
                evidence_fingerprint=macros_str,
            )
        )

    return findings
