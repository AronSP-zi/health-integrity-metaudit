"""Manifiesto reproducible, entorno, hashing determinístico, META-04 y META-05."""

from __future__ import annotations

import datetime
import hashlib
import importlib.metadata
import json
import os
import platform
import sys
from pathlib import Path
from typing import Any

import yaml

from health_audit import APP_NAME, SPEC_VERSION, __version__
from health_audit.models import ResubmissionDiff
from health_audit.paths import get_config_path, get_package_root, get_resources_dir

PACKAGE_ROOT = get_package_root()
DEFAULT_CONFIG_PATH = get_config_path()
RESOURCES_DIR = get_resources_dir()
CATALOG_MANIFEST_PATH = RESOURCES_DIR / "catalog_manifest.json"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def load_config(config_path: Path | None = None) -> tuple[dict[str, Any], str]:
    """Carga umbrales YAML usando yaml.safe_load y calcula config_sha256 determinístico."""
    target = config_path if config_path is not None else get_config_path()
    raw_bytes = target.read_bytes()
    parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"Archivo de configuración inválido: {target}")
    canonical_bytes = json.dumps(parsed, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return parsed, sha256_bytes(canonical_bytes)


def load_catalog_manifest() -> tuple[list[dict[str, Any]], str]:
    """Carga catalog_manifest.json y verifica la integridad SHA-256 de cada catálogo offline."""
    resources_dir = get_resources_dir()
    catalog_manifest_path = resources_dir / "catalog_manifest.json"
    raw = catalog_manifest_path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    catalogs = data.get("catalogs", [])
    verified: list[dict[str, Any]] = []
    for entry in sorted(catalogs, key=lambda c: c["name"]):
        cat_path = resources_dir / entry["file"]
        actual_sha = sha256_file(cat_path) if cat_path.exists() else "MISSING"
        item = dict(entry)
        item["sha256_verified"] = actual_sha == entry.get("sha256")
        verified.append(item)
    canonical = json.dumps(verified, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return verified, sha256_bytes(canonical)


def compute_run_id(
    *,
    input_hashes: dict[str, str],
    app_version: str,
    config_sha256: str,
    catalog_manifest_sha256: str,
    mode: str,
    flags: dict[str, Any],
) -> str:
    """Calcula run_id determinístico (SHA-256[:16]) sin dependencia del reloj ni uuid4."""
    payload = {
        "app_version": app_version,
        "spec_version": SPEC_VERSION,
        "mode": mode,
        "config_sha256": config_sha256,
        "catalog_manifest_sha256": catalog_manifest_sha256,
        "inputs": sorted(input_hashes.items(), key=lambda kv: kv[0]),
        "flags": {k: flags[k] for k in sorted(flags.keys())},
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


def collect_environment_metadata(fixed_timestamp: str | None = None) -> dict[str, Any]:
    """Recopila metadatos del entorno de ejecución (META-01)."""
    if fixed_timestamp:
        ts = fixed_timestamp
    else:
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    tracked_pkgs = sorted(
        [
            "defusedxml",
            "numpy",
            "pypdf",
            "PyMuPDF",
            "python-docx",
            "PyYAML",
            "requests",
            "scipy",
        ]
    )
    pkg_versions: dict[str, str] = {}
    for pkg in tracked_pkgs:
        try:
            pkg_versions[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            pkg_versions[pkg] = "not-installed"

    return {
        "app_name": APP_NAME,
        "app_version": __version__,
        "spec_version": SPEC_VERSION,
        "python_version": platform.python_version(),
        "os": platform.platform(),
        "machine": platform.machine(),
        "cpu_cores": os.cpu_count() or 1,
        "encoding": sys.getdefaultencoding(),
        "utf8_mode": True,
        "timestamp_utc": ts,
        "libraries": pkg_versions,
    }


def hash_input_files(base_path: Path, files: list[Path]) -> dict[str, str]:
    """Calcula mapa ordenado {ruta_relativa: sha256} para los archivos de entrada."""
    hashes: dict[str, str] = {}
    root = base_path if base_path.is_dir() else base_path.parent
    for file_path in sorted(files, key=lambda p: str(p)):
        rel = file_path.relative_to(root).as_posix()
        hashes[rel] = sha256_file(file_path)
    return hashes


def verify_meta_04_inputs(
    pre_hashes: dict[str, str],
    base_path: Path,
    files: list[Path],
) -> tuple[bool, dict[str, str]]:
    """Verifica META-04: ningún archivo de entrada fue modificado durante la auditoría."""
    post_hashes = hash_input_files(base_path, files)
    return pre_hashes == post_hashes, post_hashes


def compute_resubmission_diff(
    previous_manifest: dict[str, Any],
    current_manifest: dict[str, Any],
) -> ResubmissionDiff:
    """Genera resubmission_diff.json (META-05) emparejando hallazgos por finding_id estable."""
    prev_map: dict[str, dict[str, Any]] = {
        f["finding_id"]: f for f in previous_manifest.get("findings", [])
    }
    curr_map: dict[str, dict[str, Any]] = {
        f["finding_id"]: f for f in current_manifest.get("findings", [])
    }

    resolved_ids = sorted(set(prev_map.keys()) - set(curr_map.keys()))
    persisting_ids = sorted(set(prev_map.keys()) & set(curr_map.keys()))
    new_ids = sorted(set(curr_map.keys()) - set(prev_map.keys()))

    return ResubmissionDiff(
        previous_run_id=str(previous_manifest.get("run_id", "")),
        current_run_id=str(current_manifest.get("run_id", "")),
        resolved=[prev_map[fid] for fid in resolved_ids],
        persisting=[curr_map[fid] for fid in persisting_ids],
        new=[curr_map[fid] for fid in new_ids],
    )
