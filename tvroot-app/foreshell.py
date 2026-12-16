#!/usr/bin/env python3
"""Compatibility launcher for the path used by the original field notes."""
from pathlib import Path
import runpy


if __name__ == "__main__":
    runpy.run_path(
        str(Path(__file__).resolve().parents[1] / "tools" / "foreshell.py"),
        run_name="__main__",
    )
