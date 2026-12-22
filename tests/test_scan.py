"""Scan/schema regressions: VS-04 (unusable cache), VS-11 (gate), VS-18 (cve field), VS-20 (single exit policy)."""

from __future__ import annotations

import io
import json
import contextlib
from pathlib import Path

from vsac import cache, cli, scan, schema
from tests.support import make_entry, vuln, write_cache, write_raw_cache


def _project(tmp_path: Path, requirements: str) -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text(requirements)
    return project


def _scan_json(project: Path, cache_dir: Path, *extra: str) -> tuple[int, dict]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["scan", str(project), "--cache-dir", str(cache_dir), "--json", *extra])
    return code, json.loads(out.getvalue())


# ---------------------------------------------------------------- VS-04 / VS-11

def test_vs04_invalid_cache_entry_is_non_scored_and_fails_closed(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    write_raw_cache(cache_dir, "PyPI", {"requests@2.31.0": {}})

    code, report = _scan_json(project, cache_dir, "--gate", "CRITICAL")
    assert code == 1, "non-scored findings must fail closed regardless of --gate"
    finding = report["findings"][0]
    assert finding["category"] == "lookup-error"
    assert finding["non_scored"] is True


def test_vs11_gate_controls_scored_findings(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "requests@2.31.0": make_entry(osv_vulns=[{
            "id": "GHSA-x", "aliases": ["GHSA-x"],
            "database_specific": {"severity": "MEDIUM"},
        }]),
    })

    assert _scan_json(project, cache_dir)[0] == 0                 # default gate HIGH
    assert _scan_json(project, cache_dir, "--gate", "MEDIUM")[0] == 1
    assert _scan_json(project, cache_dir, "--gate", "CRITICAL")[0] == 0


def test_vs11_gate_high_is_default(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "requests@2.31.0": make_entry(osv_vulns=[vuln()]),  # CVSS 9.8
    })
    assert _scan_json(project, cache_dir)[0] == 1


def test_vs20_slopsquatting_high_actually_gates(tmp_path):
    """The removed scan.exit_code_for ignored slopsquatting HIGH; the CLI gate must not."""
    project = _project(tmp_path, "reqeusts==1.0\n")
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "reqeusts@1.0": make_entry("reqeusts", "1.0", registry_status="not_found"),
    })
    code, report = _scan_json(project, cache_dir)
    assert [f["category"] for f in report["findings"]] == ["slopsquatting"]
    assert report["findings"][0]["severity"] == "HIGH"
    assert code == 1


# ---------------------------------------------------------------- VS-18

def test_vs18_outdated_has_no_cve_field():
    findings = schema.to_findings([{
        "name": "requests", "version": "2.0.0",
        "findings": [{"type": "supply chain", "id": "OUTDATED", "detail": "old"}],
    }])
    assert "cve" not in findings[0]


def test_vs18_stale_has_no_cve_field():
    findings = schema.to_findings([{
        "name": "requests", "version": "2.0.0",
        "findings": [{"type": "supply chain", "id": "STALE", "detail": "stale"}],
    }])
    assert "cve" not in findings[0]


def test_vs18_real_cve_still_populates_cve():
    findings = schema.to_findings([{
        "name": "requests", "version": "2.0.0",
        "findings": [{"type": "CVE", "id": "CVE-2024-0001", "severity": "high"}],
    }])
    assert findings[0]["cve"] == "CVE-2024-0001"


# ---------------------------------------------------------------- VS-10 (ecosystem on result)

def test_vs10_findings_carry_their_own_ecosystem():
    findings = schema.to_findings([
        {"name": "requests", "version": "1.0", "ecosystem": "PyPI",
         "findings": [{"type": "coverage-gap", "detail": "x"}]},
        {"name": "serde", "version": "1.0", "ecosystem": "rust",
         "findings": [{"type": "coverage-gap", "detail": "x"}]},
    ])
    assert [f["location"] for f in findings] == ["PyPI:requests@1.0", "rust:serde@1.0"]
    assert [f["ecosystem"] for f in findings] == ["PyPI", "rust"]


def test_summary_counts_non_scored(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    write_raw_cache(cache_dir, "PyPI", {"requests@2.31.0": {}})
    _code, report = _scan_json(project, cache_dir)
    assert report["summary"]["non_scored_count"] == 1
    assert report["summary"]["total"] == 1


# ---------------------------------------------------------------- VS-25

def test_vs25_unnamed_vcs_note_surfaces_as_non_scored(tmp_path):
    project = _project(tmp_path, "git+https://example.invalid\nrequests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {"requests@2.31.0": make_entry()})

    code, report = _scan_json(project, cache_dir)
    assert code == 1
    lookup = [f for f in report["findings"] if f["category"] == "lookup-error"]
    assert lookup and lookup[0]["non_scored"] is True
    assert "VCS requirement" in lookup[0]["description"]
