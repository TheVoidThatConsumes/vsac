"""Packaging regressions: VS-15 (dynamic version wiring) and VS-21 (module entry points ship)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import vsac

REPO_ROOT = Path(__file__).resolve().parents[1]

_IGNORE = shutil.ignore_patterns(
    ".git", "__pycache__", ".pytest_cache", "build", "dist", "*.egg-info", ".venv",
)


def test_vs15_cli_version_flag():
    proc = subprocess.run([sys.executable, "-m", "vsac", "--version"],
                          cwd=REPO_ROOT, capture_output=True, text=True)
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"vsac {vsac.__version__}"


def test_vs15_21_wheel_builds_and_ships_entry_points(tmp_path):
    try:
        import setuptools
        if tuple(int(p) for p in setuptools.__version__.split(".")[:2]) < (77,):
            pytest.skip("setuptools >= 77 required by pyproject's build-system")
    except ImportError:  # pragma: no cover
        pytest.skip("setuptools not installed")

    source = tmp_path / "src"
    shutil.copytree(REPO_ROOT, source, ignore=_IGNORE)
    out_dir = tmp_path / "dist"

    # pip wheel (no isolation, no deps) keeps this offline and avoids
    # requiring the PyPA `build` frontend just to run the test suite.
    proc = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-build-isolation", "--no-deps",
         "--wheel-dir", str(out_dir), "."],
        cwd=source, capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr

    wheels = list(out_dir.glob("vsac-*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as wheel:
        names = set(wheel.namelist())
        assert "vsac/__main__.py" in names
        assert "vsac/_version.py" in names
        metadata_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
        metadata = wheel.read(metadata_name).decode()
        assert f"Version: {vsac.__version__}" in metadata
        entry_points = wheel.read(next(n for n in names if n.endswith("entry_points.txt"))).decode()
        assert "vsac = vsac.cli:main" in entry_points
