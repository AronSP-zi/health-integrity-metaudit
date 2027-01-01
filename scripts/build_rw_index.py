#!/usr/bin/env python3
"""Construye un índice JSON compacto y determinista del catálogo público de Retraction Watch (Crossref).

Descarga el CSV oficial de Retraction Watch desde Crossref GitLab (o lee un CSV local con `--csv`),
normaliza cada DOI en minúsculas, agrupa todos sus avisos (`Retraction`, `Correction`,
`Expression of Concern`, `Reinstatement`) con fecha ISO `YYYY-MM-DD`, resuelve correctamente
casos donde existe un `Reinstatement` posterior a una `Retraction`, y genera:

- `rw_index.json.gz` (comprimido con `mtime=0` para determinismo bit-a-bit)
- `rw_index_meta.json` (fecha de construcción, conteos y SHA-256)
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_RW_CSV_URL = (
    "https://gitlab.com/crossref/retraction-watch-data/-/raw/main/retraction_watch.csv"
)
DEFAULT_USER_AGENT = (
    "health-integrity-metaudit/1.0.0 (+https://github.com/AronSP-zi/health-integrity-metaudit)"
)

_DOI_PREFIX_RE = re.compile(r"^(?:https?://(?:dx\.)?doi\.org/|doi:\s*)", re.IGNORECASE)
_NATURE_PRIORITY = {
    "Correction": 0,
    "Expression of Concern": 1,
    "Retraction": 2,
    "Reinstatement": 3,
}


def normalize_doi(raw: str) -> str:
    """Normaliza un DOI a minúsculas limpiando prefijos URL y puntuación final."""
    val = (raw or "").strip()
    if not val:
        return ""
    val = _DOI_PREFIX_RE.sub("", val).strip()
    val = val.rstrip(".,;)")
    low = val.lower()
    if not low.startswith("10.") or "/" not in low or low == "unavailable":
        return ""
    return low


def parse_rw_date(raw: str) -> str:
    """Convierte fechas de Retraction Watch (M/D/YYYY H:MM o ISO) a formato ISO YYYY-MM-DD."""
    text = (raw or "").strip()
    if not text:
        return ""
    # Quitar hora si existe (ej. "4/6/2022 0:00" o "2022-04-06T00:00:00Z")
    date_part = text.split(" ")[0].split("T")[0].strip()

    for fmt in ("%m/%d/%Y", "%Y-%m-%d", "%Y/%m/%d", "%d/%m/%Y"):
        try:
            dt = datetime.strptime(date_part, fmt)
            return dt.strftime("%Y-%m-%d")
        except ValueError:
            continue

    m_ym = re.match(r"^((?:19|20)\d{2})-(\d{1,2})$", date_part)
    if m_ym:
        return f"{int(m_ym.group(1)):04d}-{int(m_ym.group(2)):02d}-01"
    m_y = re.match(r"^((?:19|20)\d{2})$", date_part)
    if m_y:
        return f"{int(m_y.group(1)):04d}-01-01"
    return ""


def classify_nature(raw: str) -> str:
    """Normaliza `RetractionNature` a las categorías estándar del índice."""
    low = (raw or "").strip().lower()
    if "reinstat" in low:
        return "Reinstatement"
    if "retract" in low:
        return "Retraction"
    if "expression of concern" in low:
        return "Expression of Concern"
    if "correction" in low or "erratum" in low or "corrigendum" in low:
        return "Correction"
    return (raw or "").strip() or "Other"


def _clean_reason(raw: str, max_len: int = 180) -> str:
    parts = [p.strip().lstrip("+") for p in (raw or "").split(";") if p.strip()]
    deduped: list[str] = []
    seen: set[str] = set()
    for p in parts:
        key = p.lower()
        if key not in seen:
            seen.add(key)
            deduped.append(p)
    joined = "; ".join(deduped)
    if len(joined) > max_len:
        return joined[: max_len - 1].rstrip() + "…"
    return joined


def _resolve_effective_entry(
    notices: list[tuple[str, int, int, str, str]],
) -> dict[str, Any]:
    """Resuelve el estado efectivo de un DOI a partir de sus avisos ordenados cronológicamente.

    Cada elemento en `notices` es `(iso_date, nature_priority, record_id, nature, reason)`.
    Si existe un `Reinstatement` con fecha posterior (o igual, con prioridad mayor) a la última
    `Retraction`, el estado efectivo es `REINSTATED` y NO debe marcarse como retractado activo.
    """
    ordered = sorted(notices, key=lambda item: (item[0] or "0000-00-00", item[1], item[2]))

    latest_retraction: tuple[str, int, int, str, str] | None = None
    latest_reinstatement: tuple[str, int, int, str, str] | None = None
    latest_eoc: tuple[str, int, int, str, str] | None = None
    latest_correction: tuple[str, int, int, str, str] | None = None

    compact_notices: list[dict[str, str]] = []
    seen_notice_keys: set[tuple[str, str]] = set()
    for dt, prio, rid, nature, reason in ordered:
        nkey = (nature, dt)
        if nkey not in seen_notice_keys:
            seen_notice_keys.add(nkey)
            compact_notices.append({"nature": nature, "date": dt})
        if nature == "Retraction":
            latest_retraction = (dt, prio, rid, nature, reason)
        elif nature == "Reinstatement":
            latest_reinstatement = (dt, prio, rid, nature, reason)
        elif nature == "Expression of Concern":
            latest_eoc = (dt, prio, rid, nature, reason)
        elif nature == "Correction":
            latest_correction = (dt, prio, rid, nature, reason)

    if latest_retraction is not None and latest_reinstatement is not None:
        ret_key = (latest_retraction[0] or "0000-00-00", latest_retraction[2])
        reinst_key = (latest_reinstatement[0] or "0000-00-00", latest_reinstatement[2])
        # Si el Reinstatement es posterior (o misma fecha), revoca la Retraction activa
        if latest_reinstatement[0] > latest_retraction[0] or (
            latest_reinstatement[0] == latest_retraction[0] and reinst_key >= ret_key
        ):
            return {
                "status": "REINSTATED",
                "date": latest_reinstatement[0],
                "reason": latest_reinstatement[4] or latest_retraction[4],
                "notices": compact_notices,
            }

    if latest_retraction is not None:
        return {
            "status": "RETRACTED",
            "date": latest_retraction[0],
            "reason": latest_retraction[4],
            "notices": compact_notices,
        }
    if latest_reinstatement is not None:
        return {
            "status": "REINSTATED",
            "date": latest_reinstatement[0],
            "reason": latest_reinstatement[4],
            "notices": compact_notices,
        }
    if latest_eoc is not None:
        return {
            "status": "EXPRESSION_OF_CONCERN",
            "date": latest_eoc[0],
            "reason": latest_eoc[4],
            "notices": compact_notices,
        }
    if latest_correction is not None:
        return {
            "status": "CORRECTION",
            "date": latest_correction[0],
            "reason": latest_correction[4],
            "notices": compact_notices,
        }

    last = ordered[-1]
    return {
        "status": "OTHER",
        "date": last[0],
        "reason": last[4],
        "notices": compact_notices,
    }


def build_rw_index_from_csv(
    csv_text: str,
    *,
    source_url: str = DEFAULT_RW_CSV_URL,
    snapshot_date: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Parsea el CSV de Retraction Watch y retorna `(index_payload, meta_payload)` deterministas."""
    reader = csv.DictReader(io.StringIO(csv_text))
    grouped: dict[str, list[tuple[str, int, int, str, str]]] = {}
    total_rows = 0
    rows_with_doi = 0

    for row_num, row in enumerate(reader, start=1):
        total_rows += 1
        doi = normalize_doi(row.get("OriginalPaperDOI", ""))
        if not doi:
            continue
        rows_with_doi += 1
        nature = classify_nature(row.get("RetractionNature", ""))
        dt = parse_rw_date(row.get("RetractionDate", ""))
        reason = _clean_reason(row.get("Reason", ""))
        raw_id = (row.get("Record ID") or "").strip()
        rec_id = int(raw_id) if raw_id.isdigit() else row_num
        prio = _NATURE_PRIORITY.get(nature, -1)
        grouped.setdefault(doi, []).append((dt, prio, rec_id, nature, reason))

    dois_index: dict[str, dict[str, Any]] = {}
    counts_by_status: dict[str, int] = {
        "RETRACTED": 0,
        "REINSTATED": 0,
        "EXPRESSION_OF_CONCERN": 0,
        "CORRECTION": 0,
        "OTHER": 0,
    }
    for doi in sorted(grouped.keys()):
        entry = _resolve_effective_entry(grouped[doi])
        dois_index[doi] = entry
        st = entry["status"]
        counts_by_status[st] = counts_by_status.get(st, 0) + 1

    resolved_date = snapshot_date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    metadata: dict[str, Any] = {
        "source": "Retraction Watch Database (Crossref Open Data)",
        "source_url": source_url,
        "scope": "full-retraction-watch-index",
        "version": f"{resolved_date}-retraction-watch",
        "snapshot_date": resolved_date,
        "license": "Crossref Open Retraction Watch Terms",
        "total_csv_rows": total_rows,
        "rows_with_doi": rows_with_doi,
        "unique_dois": len(dois_index),
        "counts_by_status": counts_by_status,
    }
    index_payload = {
        "metadata": metadata,
        "dois": dois_index,
    }
    return index_payload, dict(metadata)


def write_rw_index_files(
    index_payload: dict[str, Any],
    meta_payload: dict[str, Any],
    out_dir: Path,
    *,
    write_plain_json: bool = False,
) -> dict[str, Any]:
    """Escribe `rw_index.json.gz` (mtime=0) y `rw_index_meta.json` en `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_json = json.dumps(
        index_payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    gz_bytes = gzip.compress(raw_json, compresslevel=9, mtime=0)

    gz_path = out_dir / "rw_index.json.gz"
    gz_path.write_bytes(gz_bytes)

    if write_plain_json:
        (out_dir / "rw_index.json").write_bytes(raw_json)

    full_meta = dict(meta_payload)
    full_meta.update(
        {
            "file": gz_path.name,
            "json_bytes": len(raw_json),
            "gzip_bytes": len(gz_bytes),
            "sha256_json": hashlib.sha256(raw_json).hexdigest(),
            "sha256_gz": hashlib.sha256(gz_bytes).hexdigest(),
        }
    )
    meta_path = out_dir / "rw_index_meta.json"
    meta_path.write_text(
        json.dumps(full_meta, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return full_meta


def download_rw_csv(url: str = DEFAULT_RW_CSV_URL, timeout: int = 60) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        if getattr(resp, "status", 200) != 200:
            raise RuntimeError(f"Descarga fallida de {url}: HTTP {resp.status}")
        raw = resp.read()
    return raw.decode("utf-8-sig", errors="replace")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Construye el índice compacto y determinista de Retraction Watch (rw_index.json.gz + rw_index_meta.json)."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Directorio de salida donde escribir rw_index.json.gz y rw_index_meta.json.",
    )
    parser.add_argument(
        "--csv",
        type=Path,
        default=None,
        help="Ruta opcional a un archivo CSV local de Retraction Watch (omite descarga remota).",
    )
    parser.add_argument(
        "--url",
        type=str,
        default=DEFAULT_RW_CSV_URL,
        help="URL del CSV público oficial de Retraction Watch.",
    )
    parser.add_argument(
        "--snapshot-date",
        type=str,
        default=None,
        help="Fecha fija YYYY-MM-DD opcional para pruebas deterministas.",
    )
    parser.add_argument(
        "--also-plain-json",
        action="store_true",
        default=False,
        help="Opcionalmente escribe también rw_index.json sin comprimir.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="Timeout de descarga HTTP en segundos.",
    )
    args = parser.parse_args(argv)

    if args.csv is not None:
        csv_text = args.csv.read_text(encoding="utf-8-sig", errors="replace")
        source_url = str(args.csv.name)
    else:
        csv_text = download_rw_csv(url=args.url, timeout=args.timeout)
        source_url = args.url

    index_payload, meta_payload = build_rw_index_from_csv(
        csv_text,
        source_url=source_url,
        snapshot_date=args.snapshot_date,
    )
    full_meta = write_rw_index_files(
        index_payload,
        meta_payload,
        args.out_dir,
        write_plain_json=bool(args.also_plain_json),
    )
    print(json.dumps(full_meta, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
