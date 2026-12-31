"""Resolución determinística de rutas de recursos (compatible con desarrollo, wheel, Pyodide y PyInstaller)."""

from __future__ import annotations

import sys
from pathlib import Path


def get_package_root() -> Path:
    """Retorna la raíz del paquete `health_audit`, soportando binarios congelados con PyInstaller (`sys._MEIPASS`)."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidate = Path(getattr(sys, "_MEIPASS")) / "health_audit"
        if candidate.exists():
            return candidate
    return Path(__file__).resolve().parent


def get_config_path(filename: str = "default_thresholds.yaml") -> Path:
    return get_package_root() / "config" / filename


def get_resources_dir() -> Path:
    return get_package_root() / "resources"


def get_checklists_dir() -> Path:
    return get_resources_dir() / "appraisal_checklists"
