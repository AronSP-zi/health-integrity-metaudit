"""Pruebas de mitigación de sesgo editorial/geográfico: fallback global Handle System (doi.org) en REF-01a/b."""

from __future__ import annotations

import json
from pathlib import Path

from health_audit.cli import run_audit
from health_audit.ingest.security import HttpResponseData
from health_audit.manifest import load_config
from health_audit.models import Severity


def _public_dns(_host: str) -> list[str]:
    return ["93.184.216.34"]


def _write_manuscript(path: Path, ref_line: str) -> Path:
    path.write_text(
        "# Observational Cohort Study of Regional Biomarkers\n\n"
        "Authors: Dr. Kenji Sato (0000-0002-1825-0097)\n\n"
        "## Methods\n"
        "Observational cohort with ethics approval IRB-2026-44 and written informed consent.\n"
        "Funding: Public grant. Conflict of interest: None declared. No AI tools were used.\n\n"
        "## Results\n"
        "Findings align with prior regional evidence [1].\n\n"
        "## References\n"
        f"{ref_line}\n",
        encoding="utf-8",
    )
    return path


def test_doi_org_is_in_tier1_allowlist() -> None:
    cfg, _ = load_config()
    allowlist = cfg.get("network", {}).get("tier1_allowlist", [])
    assert "doi.org" in allowlist


def test_handle_system_response_code_100_emits_ref01a_critico(tmp_path: Path) -> None:
    """Si Crossref/OpenAlex/DataCite devuelven 404 y Handle System confirma responseCode=100, emite REF-01a CRITICO."""
    doi = "10.9999/nonexistent.2026.999"
    ms = _write_manuscript(
        tmp_path / "missing_doi.md",
        f"1. Sato K (2025). Nonexistent clinical paper. J Regional Med. doi:{doi}",
    )

    def transport(url: str, _headers: dict[str, str], _timeout: int) -> HttpResponseData:
        if f"doi.org/api/handles/{doi}" in url:
            body = json.dumps({"responseCode": 100, "handle": doi}).encode("utf-8")
            return HttpResponseData(404, {"content-type": "application/json"}, body, url)
        if "query.bibliographic=" in url:
            return HttpResponseData(200, {"content-type": "application/json"}, b'{"message":{"items":[]}}', url)
        if "api.openalex.org/works?search=" in url:
            return HttpResponseData(200, {"content-type": "application/json"}, b'{"results":[]}', url)
        return HttpResponseData(404, {"content-type": "application/json"}, b"{}", url)

    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out",
        online=True,
        http_transport=transport,
        dns_resolver=_public_dns,
        fixed_timestamp="2027-01-01T00:00:00Z",
    )

    ref01a = [f for f in manifest.findings if f["rule_id"] == "REF-01a"]
    assert len(ref01a) == 1
    assert ref01a[0]["severity"] == Severity.CRITICO.value
    assert "responseCode=100" in ref01a[0]["evidence"]


def test_handle_system_regional_doi_matching_html_citation_title_passes(tmp_path: Path) -> None:
    """DOI regional (responseCode=1) ausente en Crossref/OpenAlex/DataCite con <meta name='citation_title'> coincidente -> OK."""
    doi = "10.12345/jalc.2025.0042"
    target_url = "https://journal.regional-med.jp/article/0042"
    ms = _write_manuscript(
        tmp_path / "regional_ok.md",
        f"1. Tanaka H (2025). Multicenter cardiovascular risk outcomes in East Asia. Jpn J Clin Med. doi:{doi}",
    )

    def transport(url: str, headers: dict[str, str], _timeout: int) -> HttpResponseData:
        if f"doi.org/api/handles/{doi}" in url:
            payload = {
                "responseCode": 1,
                "handle": doi,
                "values": [
                    {"index": 1, "type": "URL", "data": {"format": "string", "value": target_url}},
                ],
            }
            return HttpResponseData(200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8"), url)
        if url == f"https://doi.org/{doi}" and "csl+json" in headers.get("Accept", ""):
            return HttpResponseData(406, {"content-type": "text/plain"}, b"Not Acceptable", url)
        if url == target_url:
            html_page = (
                "<!doctype html><html><head>"
                '<meta name="citation_title" content="Multicenter cardiovascular risk outcomes in East Asia">'
                '<meta name="citation_author" content="Tanaka, Hiroshi">'
                '<meta name="citation_publication_date" content="2025/03/10">'
                "<title>Regional Journal</title>"
                "</head><body><p>Abstract</p></body></html>"
            )
            return HttpResponseData(200, {"content-type": "text/html"}, html_page.encode("utf-8"), url)
        return HttpResponseData(404, {"content-type": "application/json"}, b"{}", url)

    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out",
        online=True,
        http_transport=transport,
        dns_resolver=_public_dns,
        fixed_timestamp="2027-01-01T00:00:00Z",
    )

    ref01_findings = [f for f in manifest.findings if f["rule_id"] in ("REF-01a", "REF-01b")]
    assert ref01_findings == []
    assert "REF-01a" in manifest.rules_passed
    assert "REF-01b" in manifest.rules_passed


def test_handle_system_regional_doi_mismatched_title_emits_ref01b(tmp_path: Path) -> None:
    """DOI regional válido (responseCode=1) cuyo <meta name='citation_title'> corresponde a obra distinta -> REF-01b."""
    doi = "10.12345/cnki.2024.0888"
    target_url = "https://journal.regional-cn.org/article/0888"
    ms = _write_manuscript(
        tmp_path / "regional_mismatch.md",
        f"1. Wang L (2024). Randomized trial of statin therapy in elderly stroke patients. Chin J Med. doi:{doi}",
    )

    def transport(url: str, headers: dict[str, str], _timeout: int) -> HttpResponseData:
        if f"doi.org/api/handles/{doi}" in url:
            payload = {
                "responseCode": 1,
                "handle": doi,
                "values": [
                    {"index": 1, "type": "URL", "data": {"format": "string", "value": target_url}},
                ],
            }
            return HttpResponseData(200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8"), url)
        if url == f"https://doi.org/{doi}" and "csl+json" in headers.get("Accept", ""):
            return HttpResponseData(406, {"content-type": "text/plain"}, b"", url)
        if url == target_url:
            html_page = (
                "<html><head>"
                '<meta name="citation_title" content="Agricultural soil nitrogen dynamics in rice paddies">'
                '<meta name="citation_author" content="Chen, Wei">'
                '<meta name="citation_publication_date" content="2019-05-01">'
                "</head><body></body></html>"
            )
            return HttpResponseData(200, {"content-type": "text/html"}, html_page.encode("utf-8"), url)
        return HttpResponseData(404, {"content-type": "application/json"}, b"{}", url)

    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out",
        online=True,
        http_transport=transport,
        dns_resolver=_public_dns,
        fixed_timestamp="2027-01-01T00:00:00Z",
    )

    assert not any(f["rule_id"] == "REF-01a" for f in manifest.findings)
    ref01b = [f for f in manifest.findings if f["rule_id"] == "REF-01b"]
    assert len(ref01b) == 1
    assert ref01b[0]["severity"] in (Severity.CRITICO.value, Severity.ADVERTENCIA.value)
    assert "Agricultural soil nitrogen dynamics" in ref01b[0]["evidence"]


def test_handle_system_regional_doi_with_403_emits_informativo_not_critico(tmp_path: Path) -> None:
    """DOI regional válido (responseCode=1) cuya URL destino devuelve HTTP 403 -> INFORMATIVO (nunca REF-01a CRITICO)."""
    doi = "10.12345/kisti.2025.0077"
    target_url = "https://journal.regional-kr.org/article/0077"
    ms = _write_manuscript(
        tmp_path / "regional_403.md",
        f"1. Park S (2025). Korean cohort study of metabolic syndrome. Korean J Health. doi:{doi}",
    )

    def transport(url: str, headers: dict[str, str], _timeout: int) -> HttpResponseData:
        if f"doi.org/api/handles/{doi}" in url:
            payload = {
                "responseCode": 1,
                "handle": doi,
                "values": [
                    {"index": 1, "type": "URL", "data": {"format": "string", "value": target_url}},
                ],
            }
            return HttpResponseData(200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8"), url)
        if url == f"https://doi.org/{doi}" and "csl+json" in headers.get("Accept", ""):
            return HttpResponseData(403, {"content-type": "text/plain"}, b"Forbidden", url)
        if url == target_url:
            return HttpResponseData(403, {"content-type": "text/html"}, b"<html><title>403 Forbidden</title></html>", url)
        return HttpResponseData(404, {"content-type": "application/json"}, b"{}", url)

    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out",
        online=True,
        http_transport=transport,
        dns_resolver=_public_dns,
        fixed_timestamp="2027-01-01T00:00:00Z",
    )

    assert not any(f["rule_id"] == "REF-01a" for f in manifest.findings)
    info_hits = [
        f for f in manifest.findings
        if f["rule_id"] == "REF-01b" and f["severity"] == Severity.INFORMATIVO.value
    ]
    assert len(info_hits) == 1
    assert info_hits[0]["human_review_required"] is True
    assert "Handle System" in info_hits[0]["evidence"]
    assert "verificación manual" in info_hits[0]["evidence"].lower()


def test_handle_system_csl_json_content_negotiation_passes_without_html(tmp_path: Path) -> None:
    """Cuando content negotiation CSL-JSON en doi.org devuelve título coincidente, valida directamente sin raspar HTML."""
    doi = "10.12345/medra.2025.0123"
    target_url = "https://journal.medra-eu.it/article/0123"
    ms = _write_manuscript(
        tmp_path / "regional_csl.md",
        f"1. Rossi M (2025). Mediterranean diet and cognitive aging in southern Europe. Eur J Nutr. doi:{doi}",
    )

    def transport(url: str, headers: dict[str, str], _timeout: int) -> HttpResponseData:
        if f"doi.org/api/handles/{doi}" in url:
            payload = {
                "responseCode": 1,
                "handle": doi,
                "values": [{"index": 1, "type": "URL", "data": {"format": "string", "value": target_url}}],
            }
            return HttpResponseData(200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8"), url)
        if url == f"https://doi.org/{doi}" and "csl+json" in headers.get("Accept", ""):
            csl = {
                "DOI": doi,
                "title": "Mediterranean diet and cognitive aging in southern Europe",
                "author": [{"family": "Rossi", "given": "Marco"}],
                "issued": {"date-parts": [[2025]]},
            }
            return HttpResponseData(200, {"content-type": "application/vnd.citationstyles.csl+json"}, json.dumps(csl).encode("utf-8"), url)
        if url == target_url:
            raise AssertionError("No debía solicitar HTML si CSL-JSON ya devolvió metadatos válidos")
        return HttpResponseData(404, {"content-type": "application/json"}, b"{}", url)

    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out",
        online=True,
        http_transport=transport,
        dns_resolver=_public_dns,
        fixed_timestamp="2027-01-01T00:00:00Z",
    )

    assert [f for f in manifest.findings if f["rule_id"] in ("REF-01a", "REF-01b")] == []
    assert "REF-01a" in manifest.rules_passed
    assert "REF-01b" in manifest.rules_passed
