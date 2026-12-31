"""Health Integrity Metaudit — Filtro determinístico de integridad científica."""

__version__ = "1.0.0"
SPEC_VERSION = "1.6.0"
APP_NAME = "health-integrity-metaudit"
AUTHOR_NAME = "Aron Benjamín Salinas Pérez"
AUTHOR_ORCID = "0009-0004-7046-5564"
ZENODO_DOI = "10.5281/zenodo.PENDING"
REPO_URL = "https://github.com/AronSP-zi/health-integrity-metaudit"


def get_citation_identifier(zenodo_doi: str | None = None) -> str:
    """Retorna 'DOI Zenodo: ...' si ya fue emitido o la URL oficial del repositorio si aún está PENDING."""
    doi_val = ZENODO_DOI if zenodo_doi is None else zenodo_doi
    if not doi_val or "PENDING" in doi_val.upper():
        return f"Repositorio: {REPO_URL}"
    return f"DOI Zenodo: {doi_val}"
