"""Punto de entrada limpio para empaquetado de ejecutables autocontenidos con PyInstaller."""

from __future__ import annotations

from health_audit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
