"""Scraper ético de fuentes de Acceso Abierto legal (--verify-citations-fulltext, Nivel 2 SEC-02/03/04)."""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse
from urllib.robotparser import RobotFileParser

from health_audit.ingest.security import (
    CircuitOpenError,
    SafeHttpClient,
    SecurityError,
    inspect_pdf_active_content,
    parse_xml_safe,
)

ALLOWED_OA_CONTENT_TYPES = (
    "text/html",
    "application/xhtml+xml",
    "application/pdf",
    "application/xml",
    "text/xml",
)

_PAYWALL_OR_CAPTCHA_RE = re.compile(
    r"\b(?:purchase\s+(?:pdf|access|this\s+article)|buy\s+this\s+article|institutional\s+login|"
    r"sign\s+in\s+to\s+access|subscribe\s+to\s+read|get\s+full\s+access|"
    r"verify\s+you\s+are\s+human|g-recaptcha|hcaptcha|cf-turnstile|captcha\s+required)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FetchedSource:
    doi: str
    source_url: str | None
    source_type: str  # "jats_xml" | "html" | "pdf" | "abstract_only" | "unavailable"
    is_fulltext: bool
    title: str
    abstract: str
    text: str
    access_status: str  # "OK_FULLTEXT" | "FUENTE_BAJO_PAYWALL_SOLO_ABSTRACT" | "ROBOTS_TXT_DISALLOWED" | "NO_OA_DISPONIBLE" | "ERROR_RED"


class _CleanHtmlTextExtractor(HTMLParser):
    """Extractor determinístico de texto HTML con stdlib (sin ejecutar scripts ni cargar recursos externos)."""

    _SKIP_TAGS = {"script", "style", "noscript", "svg", "nav", "header", "footer", "aside"}
    _BLOCK_TAGS = {"p", "div", "section", "article", "h1", "h2", "h3", "h4", "li", "tr", "br"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
        elif self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [re.sub(r"\s+", " ", ln).strip() for ln in raw.splitlines()]
        return "\n".join(ln for ln in lines if ln)


def extract_text_from_html(html_bytes: bytes) -> str:
    """Extrae texto limpio desde bytes HTML."""
    extractor = _CleanHtmlTextExtractor()
    extractor.feed(html_bytes.decode("utf-8", errors="replace"))
    extractor.close()
    return extractor.get_text()


def extract_text_from_jats_xml(xml_bytes: bytes) -> tuple[str, str, str]:
    """Extrae (title, abstract, full_text) desde JATS XML usando defusedxml (anti-XXE SEC-04)."""
    root = parse_xml_safe(xml_bytes)

    def _collect_text(elem: Any) -> str:
        parts = [t.strip() for t in elem.itertext() if t and t.strip()]
        return re.sub(r"\s+", " ", " ".join(parts)).strip()

    title = ""
    abstract_parts: list[str] = []
    body_parts: list[str] = []

    for elem in root.iter():
        local = elem.tag.split("}")[-1].lower()
        if local == "article-title" and not title:
            title = _collect_text(elem)
        elif local == "abstract":
            txt = _collect_text(elem)
            if txt:
                abstract_parts.append(txt)
        elif local == "body":
            for p in elem.iter():
                if p.tag.split("}")[-1].lower() in ("p", "title"):
                    ptxt = _collect_text(p)
                    if ptxt:
                        body_parts.append(ptxt)

    abstract = "\n".join(abstract_parts).strip()
    full_text = "\n".join([title, abstract] + body_parts).strip()
    return title, abstract, full_text


def extract_text_from_pdf_bytes(pdf_bytes: bytes, tmp_dir: Path) -> str:
    """Parsea PDF OA descargado con validación SEC-04 y archivo efímero borrado en finally (SEC-03)."""
    active = inspect_pdf_active_content(pdf_bytes)
    if active:
        raise SecurityError(
            "SEC-04",
            f"PDF OA descargado rechazado por contenido activo potencialmente hostil: {active}",
        )

    tmp_pdf = tmp_dir / "oa_source.pdf"
    try:
        tmp_pdf.write_bytes(pdf_bytes)
        try:
            import pymupdf  # type: ignore[import-not-found]

            doc = pymupdf.open(str(tmp_pdf))
            try:
                return "\n\n".join((pg.get_text("text") or "") for pg in doc).strip()
            finally:
                doc.close()
        except ImportError:
            import io
            from pypdf import PdfReader

            reader = PdfReader(io.BytesIO(pdf_bytes))
            return "\n\n".join((pg.extract_text() or "") for pg in reader.pages).strip()
    finally:
        if tmp_pdf.exists():
            tmp_pdf.unlink(missing_ok=True)


def reconstruct_openalex_abstract(inverted_index: dict[str, list[int]] | None) -> str:
    """Reconstruye determinísticamente un abstract desde abstract_inverted_index de OpenAlex."""
    if not isinstance(inverted_index, dict) or not inverted_index:
        return ""
    positioned: list[tuple[int, str]] = []
    for word in sorted(inverted_index.keys()):
        for pos in inverted_index[word]:
            positioned.append((int(pos), str(word)))
    positioned.sort(key=lambda pair: (pair[0], pair[1]))
    return " ".join(word for _, word in positioned).strip()


class EthicalOAScraper:
    """Scraper ético de fuentes OA legales (Europe PMC JATS XML -> Unpaywall/OpenAlex OA HTML/PDF)."""

    def __init__(
        self,
        *,
        http_client: SafeHttpClient,
        tmp_dir: Path,
        max_source_mb: int = 20,
        max_rps_per_host: float = 1.0,
        email: str | None = None,
    ) -> None:
        self.http_client = http_client
        self.tmp_dir = tmp_dir
        self.max_source_bytes = max(1, int(max_source_mb)) * 1024 * 1024
        self.min_delay_per_host = 1.0 / max(float(max_rps_per_host), 0.1)
        self.email = email or os.environ.get("AUDIT_API_EMAIL", "research-integrity@example.org")
        self._robots_cache: dict[str, RobotFileParser | None] = {}
        self._last_host_fetch: dict[str, float] = {}
        self._doi_cache: dict[str, FetchedSource] = {}

    def _respect_rate_limit(self, hostname: str) -> None:
        """Aplica rate limit determinístico <= 1 req/s por dominio en red real."""
        if self.http_client.transport is not None:
            return
        now = time.monotonic()
        prev = self._last_host_fetch.get(hostname)
        if prev is not None:
            elapsed = now - prev
            if elapsed < self.min_delay_per_host:
                time.sleep(self.min_delay_per_host - elapsed)
        self._last_host_fetch[hostname] = time.monotonic()

    def is_allowed_by_robots(self, url: str) -> bool:
        """Consulta y respeta estrictamente robots.txt antes de descargar cualquier HTML/PDF externo."""
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            return False
        if host not in self._robots_cache:
            robots_url = f"https://{host}/robots.txt"
            try:
                resp = self.http_client.get(
                    robots_url,
                    tier=2,
                    extra_headers={"Accept": "text/plain"},
                    max_bytes=512 * 1024,
                )
                if resp.status_code == 404:
                    self._robots_cache[host] = None  # Permitido según RFC 9309
                elif resp.status_code == 200:
                    rp = RobotFileParser()
                    rp.set_url(robots_url)
                    rp.parse(resp.body.decode("utf-8", errors="replace").splitlines())
                    self._robots_cache[host] = rp
                else:
                    # 401/403/5xx -> fail-safe conservador: no scrapear
                    rp_deny = RobotFileParser()
                    rp_deny.parse(["User-agent: *", "Disallow: /"])
                    self._robots_cache[host] = rp_deny
            except (SecurityError, CircuitOpenError, Exception):
                rp_deny = RobotFileParser()
                rp_deny.parse(["User-agent: *", "Disallow: /"])
                self._robots_cache[host] = rp_deny

        rp_cached = self._robots_cache[host]
        if rp_cached is None:
            return True
        return bool(
            rp_cached.can_fetch(self.http_client.user_agent, url)
            and rp_cached.can_fetch("*", url)
        )

    def fetch_by_doi(self, doi: str) -> FetchedSource:
        """Cascada legal OA: (1) Europe PMC JATS XML -> (2) Unpaywall OA -> (3) OpenAlex OA / abstract."""
        norm_doi = doi.strip().lower()
        if norm_doi in self._doi_cache:
            return self._doi_cache[norm_doi]

        if not self.http_client.online:
            res = FetchedSource(norm_doi, None, "unavailable", False, "", "", "", "ERROR_RED")
            self._doi_cache[norm_doi] = res
            return res

        encoded_doi = quote(norm_doi, safe="/();:_-.")
        best_title = ""
        best_abstract = ""
        candidate_oa_urls: list[str] = []

        # --- Paso 1: Europe PMC (búsqueda + JATS XML si es Open Access) ---
        try:
            q = quote(f'DOI:"{norm_doi}"')
            epmc_url = f"https://www.ebi.ac.uk/europepmc/webservices/rest/search?query={q}&format=json&resultType=core"
            r_epmc = self.http_client.get(epmc_url, tier=1)
            if r_epmc.status_code == 200:
                payload = json.loads(r_epmc.body.decode("utf-8"))
                results = payload.get("resultList", {}).get("result", [])
                if results:
                    rec = results[0]
                    best_title = str(rec.get("title") or best_title)
                    best_abstract = str(rec.get("abstractText") or best_abstract)
                    pmcid = str(rec.get("pmcid") or "").strip()
                    is_oa = str(rec.get("isOpenAccess") or "").upper() == "Y"
                    if pmcid and is_oa:
                        xml_url = f"https://www.ebi.ac.uk/europepmc/webservices/rest/{pmcid}/fullTextXML"
                        r_xml = self.http_client.get(
                            xml_url,
                            tier=1,
                            extra_headers={"Accept": "application/xml"},
                            max_bytes=self.max_source_bytes,
                        )
                        if r_xml.status_code == 200 and r_xml.body:
                            t_xml, abs_xml, full_xml = extract_text_from_jats_xml(r_xml.body)
                            if full_xml:
                                res = FetchedSource(
                                    doi=norm_doi,
                                    source_url=xml_url,
                                    source_type="jats_xml",
                                    is_fulltext=True,
                                    title=t_xml or best_title,
                                    abstract=abs_xml or best_abstract,
                                    text=full_xml,
                                    access_status="OK_FULLTEXT",
                                )
                                self._doi_cache[norm_doi] = res
                                return res
        except (SecurityError, CircuitOpenError, Exception):
            pass

        # --- Paso 2: Unpaywall (URL de acceso abierto legal) ---
        try:
            upw_url = f"https://api.unpaywall.org/v2/{encoded_doi}?email={quote(self.email)}"
            r_upw = self.http_client.get(upw_url, tier=1)
            if r_upw.status_code == 200:
                upw = json.loads(r_upw.body.decode("utf-8"))
                best_title = str(upw.get("title") or best_title)
                if upw.get("is_oa"):
                    loc = upw.get("best_oa_location") or {}
                    for key in ("url_for_pdf", "url_for_landing_page", "url"):
                        u = str(loc.get(key) or "").strip()
                        if u.startswith("https://") and u not in candidate_oa_urls:
                            candidate_oa_urls.append(u)
        except (SecurityError, CircuitOpenError, Exception):
            pass

        # --- Paso 3: OpenAlex (best_oa_location + abstract_inverted_index) ---
        try:
            oa_meta_url = f"https://api.openalex.org/works/https://doi.org/{encoded_doi}"
            r_oa = self.http_client.get(oa_meta_url, tier=1)
            if r_oa.status_code == 200:
                oa = json.loads(r_oa.body.decode("utf-8"))
                best_title = str(oa.get("title") or best_title)
                if not best_abstract:
                    best_abstract = reconstruct_openalex_abstract(oa.get("abstract_inverted_index"))
                best_loc = oa.get("best_oa_location") or {}
                if best_loc.get("is_oa"):
                    for key in ("pdf_url", "landing_page_url"):
                        u = str(best_loc.get(key) or "").strip()
                        if u.startswith("https://") and u not in candidate_oa_urls:
                            candidate_oa_urls.append(u)
        except (SecurityError, CircuitOpenError, Exception):
            pass

        # --- Paso 4: Descarga ética Nivel 2 de URL OA (robots.txt + anti-SSRF + Content-Type + no paywall) ---
        saw_robots_disallow = False
        for oa_url in candidate_oa_urls:
            if not self.is_allowed_by_robots(oa_url):
                saw_robots_disallow = True
                continue
            host = (urlparse(oa_url).hostname or "").lower()
            self._respect_rate_limit(host)
            try:
                resp = self.http_client.get(
                    oa_url,
                    tier=2,
                    extra_headers={"Accept": "application/pdf,text/html,application/xml;q=0.9"},
                    max_bytes=self.max_source_bytes,
                )
            except (SecurityError, CircuitOpenError, Exception):
                continue

            if resp.status_code in (401, 403):
                # Paywall o login requerido: jamás eludir
                continue
            if resp.status_code != 200 or not resp.body:
                continue

            ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
            if ctype and ctype not in ALLOWED_OA_CONTENT_TYPES:
                continue

            if ctype == "application/pdf" or resp.body.startswith(b"%PDF"):
                try:
                    pdf_text = extract_text_from_pdf_bytes(resp.body, self.tmp_dir)
                except SecurityError:
                    continue
                if len(pdf_text) >= 200:
                    res = FetchedSource(
                        doi=norm_doi,
                        source_url=oa_url,
                        source_type="pdf",
                        is_fulltext=True,
                        title=best_title,
                        abstract=best_abstract,
                        text=pdf_text,
                        access_status="OK_FULLTEXT",
                    )
                    self._doi_cache[norm_doi] = res
                    return res
            elif ctype in ("application/xml", "text/xml"):
                try:
                    t_xml, abs_xml, full_xml = extract_text_from_jats_xml(resp.body)
                except SecurityError:
                    continue
                if len(full_xml) >= 200:
                    res = FetchedSource(
                        doi=norm_doi,
                        source_url=oa_url,
                        source_type="jats_xml",
                        is_fulltext=True,
                        title=t_xml or best_title,
                        abstract=abs_xml or best_abstract,
                        text=full_xml,
                        access_status="OK_FULLTEXT",
                    )
                    self._doi_cache[norm_doi] = res
                    return res
            else:
                html_text = extract_text_from_html(resp.body)
                if _PAYWALL_OR_CAPTCHA_RE.search(html_text) and len(html_text) < 2500:
                    # Página de paywall/CAPTCHA: jamás eludir
                    continue
                if len(html_text) >= 250:
                    res = FetchedSource(
                        doi=norm_doi,
                        source_url=oa_url,
                        source_type="html",
                        is_fulltext=True,
                        title=best_title,
                        abstract=best_abstract,
                        text=html_text,
                        access_status="OK_FULLTEXT",
                    )
                    self._doi_cache[norm_doi] = res
                    return res

        # --- Paso 5: Degradación elegante a abstract abierto o no disponible ---
        if saw_robots_disallow:
            status = "ROBOTS_TXT_DISALLOWED"
        elif best_abstract:
            status = "FUENTE_BAJO_PAYWALL_SOLO_ABSTRACT"
        else:
            status = "NO_OA_DISPONIBLE"

        res = FetchedSource(
            doi=norm_doi,
            source_url=None,
            source_type="abstract_only" if best_abstract else "unavailable",
            is_fulltext=False,
            title=best_title,
            abstract=best_abstract,
            text=best_abstract,
            access_status=status,
        )
        self._doi_cache[norm_doi] = res
        return res
