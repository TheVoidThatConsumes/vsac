"""CLI regressions: VS-08 (file dispatch), VS-10 (mixed manifests), VS-19 (phantom surface), VS-21 (module entry)."""

from __future__ import annotations

import io
import json
import contextlib
import subprocess
import sys
from pathlib import Path

import pytest

import vsac
from vsac import cli
from tests.support import make_entry, write_cache

REPO_ROOT = Path(__file__).resolve().parents[1]

requires_tomllib = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="stdlib tomllib is Python 3.11+"
)


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------- VS-08

@requires_tomllib
def test_vs08_pyproject_file_target_is_not_parsed_as_requirements(tmp_path):
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nname = "x"\ndependencies = ["requests==2.31.0"]\n')
    targets, declined = cli._detect_targets(str(pyproject), None)
    assert not declined
    assert targets[0]["packages"] == [("requests", "2.31.0")]
    assert targets[0]["ecosystem"] == "PyPI"


def test_vs08_forced_pypi_on_directory_finds_requirements(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    targets, _ = cli._detect_targets(str(project), "PyPI")
    assert targets[0]["packages"] == [("requests", "2.31.0")]


def test_vs08_forced_pypi_on_directory_without_manifest_is_usage_error(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    with pytest.raises(Exception) as exc:
        cli._detect_targets(str(project), "PyPI")
    assert "requirements.txt" in str(exc.value)


def test_vs08_package_lock_file_target_dispatches_to_npm(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"packages": {"": {}, "node_modules/lodash": {"version": "4.17.21"}}}))
    targets, _ = cli._detect_targets(str(lock), None)
    assert targets[0]["ecosystem"] == "npm"
    assert targets[0]["packages"] == [("lodash", "4.17.21")]


def test_vs08_unknown_file_target_is_usage_error(tmp_path):
    unknown = tmp_path / "something.json"
    unknown.write_text("{}")
    with pytest.raises(Exception) as exc:
        cli._detect_targets(str(unknown), None)
    assert "Unrecognized" in str(exc.value)


# ---------------------------------------------------------------- VS-10

@requires_tomllib
def test_vs10_mixed_repo_scans_every_ecosystem(tmp_path):
    project = tmp_path / "mixed"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    (project / "package-lock.json").write_text(json.dumps({
        "packages": {"": {}, "node_modules/lodash": {"version": "4.17.21"}},
    }))
    (project / "Cargo.lock").write_text('[[package]]\nname = "serde"\nversion = "1.0.0"\n')

    targets, _ = cli._detect_targets(str(project), None)
    assert {t["ecosystem"] for t in targets} == {"PyPI", "npm", "rust"}

    code, out, _ = _run(["scan", str(project), "--json", "--cache-dir", str(tmp_path / "empty")])
    report = json.loads(out)
    ecosystems = {f["ecosystem"] for f in report["findings"]}
    assert ecosystems == {"PyPI", "npm", "rust"}
    assert code == 1  # coverage gaps: no cache


@requires_tomllib
def test_vs10_pypi_prefers_requirements_over_pyproject(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    (project / "pyproject.toml").write_text('[project]\nname = "x"\ndependencies = ["flask==2.0"]\n')
    targets, _ = cli._detect_targets(str(project), None)
    pypi = [t for t in targets if t["ecosystem"] == "PyPI"]
    assert len(pypi) == 1
    assert pypi[0]["packages"] == [("requests", "2.31.0")]


# ---------------------------------------------------------------- VS-19

def test_vs19_no_references_to_nonexistent_audit_command():
    package_dir = Path(vsac.__file__).parent
    offenders = [p.name for p in package_dir.glob("*.py") if "vsac audit" in p.read_text(encoding="utf-8")]
    assert offenders == [], f"messages reference a nonexistent `vsac audit` command: {offenders}"


def test_vs19_gate_flag_exists():
    parser = cli.build_parser()
    args = parser.parse_args(["scan", ".", "--gate", "MEDIUM"])
    assert args.gate == "MEDIUM"
    with pytest.raises(SystemExit):
        parser.parse_args(["scan", ".", "--gate", "SEVERE"])


# ---------------------------------------------------------------- VS-21

def test_vs21_python_dash_m_vsac_works():
    proc = subprocess.run([sys.executable, "-m", "vsac", "--version"],
                          cwd=REPO_ROOT, capture_output=True, text=True)
    assert proc.returncode == 0
    assert vsac.__version__ in proc.stdout


def test_vs21_no_runtimewarning_from_module_entry():
    proc = subprocess.run([sys.executable, "-m", "vsac.cli", "--help"],
                          cwd=REPO_ROOT, capture_output=True, text=True)
    assert proc.returncode == 0
    assert "RuntimeWarning" not in proc.stderr


def test_vs21_import_vsac_does_not_load_requests_or_cli():
    code = (
        "import sys, vsac; "
        "print('requests' in sys.modules, 'vsac.cli' in sys.modules)"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT,
                          capture_output=True, text=True)
    assert proc.stdout.strip() == "False False"


# ---------------------------------------------------------------- VS-26 end-to-end

@requires_tomllib
def test_vs26_editable_project_is_scanned_not_silently_dropped(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "pyproject.toml").write_text('[project]\nname = "local-proj"\nversion = "1.2.3"\n')
    (project / "requirements.txt").write_text("-e .\n")

    code, out, _ = _run(["scan", str(project), "--json", "--cache-dir", str(tmp_path / "cache")])
    report = json.loads(out)
    assert code == 1
    assert report["findings"][0]["package"] == "local-proj"
    assert report["findings"][0]["category"] == "coverage-gap"


# ---------------------------------------------------------------- installed-version resolution

def test_range_installed_resolves_to_concrete_version(tmp_path, monkeypatch):
    from vsac import parsers
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("jsonschema>=4.20,<5.0\n")
    monkeypatch.setattr(parsers, "resolve_installed_version",
                        lambda name: "4.26.0" if name == "jsonschema" else None)

    targets, _ = cli._detect_targets(str(project), None, resolve_installed=True)
    assert targets[0]["packages"] == [("jsonschema", "4.26.0")]


def test_range_not_installed_stays_unpinned(tmp_path, monkeypatch):
    from vsac import parsers
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("jsonschema>=4.20,<5.0\n")
    monkeypatch.setattr(parsers, "resolve_installed_version", lambda name: None)

    targets, _ = cli._detect_targets(str(project), None, resolve_installed=True)
    assert targets[0]["packages"] == [("jsonschema", None)]


def test_exact_pin_is_never_overridden_by_installed_version(tmp_path, monkeypatch):
    from vsac import parsers
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("jsonschema==4.20.0\n")
    monkeypatch.setattr(parsers, "resolve_installed_version", lambda name: "4.26.0")

    targets, _ = cli._detect_targets(str(project), None, resolve_installed=True)
    assert targets[0]["packages"] == [("jsonschema", "4.20.0")]


def test_no_resolve_installed_flag_keeps_manifest_version(tmp_path, monkeypatch):
    from vsac import parsers
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("jsonschema>=4.20,<5.0\n")
    monkeypatch.setattr(parsers, "resolve_installed_version", lambda name: "4.26.0")

    code, out, _ = _run(["scan", str(project), "--json", "--cache-dir", str(tmp_path / "cache"),
                        "--no-resolve-installed"])
    report = json.loads(out)
    assert code == 1
    assert report["findings"][0]["version"] is None
    assert report["findings"][0]["non_scored"] is True
