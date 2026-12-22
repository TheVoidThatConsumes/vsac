"""Reachability regressions (VS-I5): offline import heuristic, never a severity change.

The heuristic answers "does the project's source import this dependency?"
with reachable / not_found / unknown. not_found is never proof, so it must
never remove or downgrade a CVE -- these tests pin that.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import threading
from pathlib import Path

import pytest

from vsac import cache, cli, reachability, schema
from tests.support import make_entry, now_iso, vuln, write_cache


def _scan(root: Path, deps: list[tuple[str, str]]) -> dict:
    return reachability.scan_project(root, deps)


def _scan_json(project: Path, cache_dir: Path, *extra: str) -> tuple[int, dict]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["scan", str(project), "--cache-dir", str(cache_dir), "--json", *extra])
    return code, json.loads(out.getvalue())


def _vuln_project(tmp_path: Path, source: str = "import requests\n") -> tuple[Path, Path]:
    """A project with one CVE-bearing dependency and one source file."""
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    if source:
        (project / "app.py").write_text(source)
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {"requests@2.31.0": make_entry(osv_vulns=[vuln()])})
    return project, cache_dir


# ---------------------------------------------------------------- reachable

def test_python_import_is_reachable(tmp_path):
    (tmp_path / "app.py").write_text("import requests\n")
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "reachable"
    assert result["evidence"] == ["app.py:1"]
    assert result["matches"] == 1
    assert result["files_scanned"] == 1


def test_python_from_import_uses_top_level_module_only(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text("import os\nfrom requests.sessions import Session\n")
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "reachable"
    assert result["evidence"] == ["pkg/mod.py:2"]


@pytest.mark.parametrize("source", [
    "const x = require('lodash');\n",
    "import x from 'lodash/fp';\n",
    "import 'lodash';\n",
    "const x = await import('lodash');\n",
])
def test_js_import_forms_are_reachable(tmp_path, source):
    (tmp_path / "app.js").write_text(source)
    result = _scan(tmp_path, [("lodash", "npm")])[("npm", "lodash")]
    assert result["state"] == "reachable"


def test_js_scoped_package_keeps_scope_and_drops_subpath(tmp_path):
    (tmp_path / "app.ts").write_text("import x from '@scope/pkg/sub';\n")
    result = _scan(tmp_path, [("@scope/pkg", "npm")])[("npm", "@scope/pkg")]
    assert result["state"] == "reachable"


def test_rust_use_is_reachable_and_normalized(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.rs").write_text("use serde_json::Value;\n")
    result = _scan(tmp_path, [("serde-json", "rust")])[("rust", "serde-json")]
    assert result["state"] == "reachable"
    assert result["evidence"] == ["src/main.rs:1"]


def test_go_import_block_matches_module_path_prefix(tmp_path):
    (tmp_path / "main.go").write_text(
        'package main\n\nimport (\n\t"fmt"\n\t"github.com/x/y/sub"\n)\n')
    result = _scan(tmp_path, [("github.com/x/y", "go")])[("go", "github.com/x/y")]
    assert result["state"] == "reachable"
    assert result["evidence"] == ["main.go:5"]


# ---------------------------------------------------------------- not_found / unknown

def test_not_found_when_source_exists_without_import(tmp_path):
    (tmp_path / "app.py").write_text("import os\n")
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "not_found"
    assert result["evidence"] == []


def test_unknown_on_empty_project(tmp_path):
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "unknown"
    assert "no scannable" in result["reason"]


def test_unknown_when_only_skipped_directories_have_source(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("require('lodash')\n")
    result = _scan(tmp_path, [("lodash", "npm")])[("npm", "lodash")]
    assert result["state"] == "unknown"


def test_unknown_for_unsupported_ecosystem(tmp_path):
    (tmp_path / "app.py").write_text("import requests\n")
    result = _scan(tmp_path, [("requests", "maven")])[("maven", "requests")]
    assert result["state"] == "unknown"
    assert "unsupported ecosystem" in result["reason"]


# ---------------------------------------------------------------- normalization

@pytest.mark.parametrize("dependency_name", ["typing-extensions", "typing_extensions", "Typing_Extensions"])
def test_distribution_name_matches_underscore_import(tmp_path, dependency_name):
    (tmp_path / "app.py").write_text("import typing_extensions\n")
    result = _scan(tmp_path, [(dependency_name, "PyPI")])[("PyPI", dependency_name)]
    assert result["state"] == "reachable"


def test_dotted_distribution_matches_top_level_import(tmp_path):
    (tmp_path / "app.py").write_text("from ruamel.yaml import YAML\n")
    result = _scan(tmp_path, [("ruamel.yaml", "PyPI")])[("PyPI", "ruamel.yaml")]
    assert result["state"] == "reachable"


# ---------------------------------------------------------------- skips

def test_vendored_minified_and_binary_files_are_skipped(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "lib.py").write_text("import requests\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("require('lodash')\n")
    (tmp_path / "bundle.min.js").write_text("require('lodash')\n")
    (tmp_path / "huge.py").write_text("import requests  # " + "x" * 3000 + "\n")
    # The blob would parse as a real import if it were read: only the NUL
    # check stands between it and a false "reachable" (the NUL is on its
    # own line so the import line itself is clean).
    (tmp_path / "blob.py").write_bytes(b"import requests\n\x00binary")
    # A normal file per language keeps the state at not_found rather than
    # unknown: something WAS scanned and nothing matched.
    (tmp_path / "app.py").write_text("import os\n")
    (tmp_path / "app.js").write_text("const x = 1;\n")

    results = _scan(tmp_path, [("requests", "PyPI"), ("lodash", "npm")])
    assert results[("PyPI", "requests")]["state"] == "not_found"
    assert results[("npm", "lodash")]["state"] == "not_found"


def test_hidden_directories_are_pruned(tmp_path):
    hidden = tmp_path / ".hidden"
    hidden.mkdir()
    (hidden / "app.py").write_text("import requests\n")
    (tmp_path / "app.py").write_text("import os\n")
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "not_found"


def test_symlinked_source_file_is_skipped(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("import requests\n")
    project = tmp_path / "proj"
    project.mkdir()
    (project / "app.py").write_text("import os\n")
    try:
        (project / "link.py").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks not supported here")

    result = _scan(project, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "not_found"


def test_fifo_with_source_suffix_is_skipped(tmp_path, monkeypatch):
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo not available")
    project = tmp_path / "proj"
    project.mkdir()
    try:
        os.mkfifo(project / "pipe.py")
    except OSError:
        pytest.skip("FIFO creation not supported here")
    (project / "app.py").write_text("import os\n")

    opened: list = []
    real_read = reachability._read_bytes

    def recording_read(path, limit):
        opened.append(Path(path).name)
        return real_read(path, limit)

    monkeypatch.setattr(reachability, "_read_bytes", recording_read)

    outcome: dict = {}

    def run() -> None:
        outcome["result"] = _scan(project, [("requests", "PyPI")])

    # A blocking open/read of the FIFO would hang forever; run the scan in
    # a daemon thread so a regression fails the test instead of the suite.
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout=10)
    assert not worker.is_alive(), "scan_project blocked on a FIFO"
    assert "pipe.py" not in opened, "the FIFO was opened instead of skipped"
    assert outcome["result"][("PyPI", "requests")]["state"] == "not_found"


def test_binary_nul_after_the_first_chunk_is_still_skipped(tmp_path):
    (tmp_path / "app.py").write_text("import os\n")
    # Short lines only (a long one would be skipped as minified), with the
    # NUL past the first 8 KiB: only a whole-file binary check catches it.
    (tmp_path / "blob.py").write_bytes(b"import requests\n" + b"# pad\n" * 2000 + b"\x00tail")
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "not_found"


# ---------------------------------------------------------------- bounds

def test_file_cap_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(reachability, "MAX_FILES", 1)
    (tmp_path / "a.py").write_text("import os\n")
    (tmp_path / "z.py").write_text("import requests\n")
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "not_found"
    assert result["files_scanned"] == 1
    assert result["truncated"] is True


def test_evidence_and_match_count_are_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(reachability, "MAX_EVIDENCE", 2)
    monkeypatch.setattr(reachability, "MAX_MATCHES", 3)
    for i in range(5):
        (tmp_path / f"m{i}.py").write_text("import requests\n")
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "reachable"
    assert result["matches"] == 3
    assert len(result["evidence"]) == 2
    assert result["truncated"] is True


def test_file_size_cap_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(reachability, "MAX_FILE_BYTES", 16)
    (tmp_path / "big.py").write_text("import requests\n" + "# padding\n" * 10)
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "unknown"
    assert result["truncated"] is True


def test_truncated_is_per_dependency(tmp_path, monkeypatch):
    monkeypatch.setattr(reachability, "MAX_MATCHES", 1)
    (tmp_path / "a.py").write_text("import requests\nimport requests\n")
    (tmp_path / "b.py").write_text("import flask\n")
    results = _scan(tmp_path, [("requests", "PyPI"), ("flask", "PyPI")])
    assert results[("PyPI", "requests")]["matches"] == 1
    assert results[("PyPI", "requests")]["truncated"] is True
    assert results[("PyPI", "flask")]["matches"] == 1
    assert results[("PyPI", "flask")]["truncated"] is False


def test_unreadable_source_file_is_reported(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("import os\n")
    (tmp_path / "bad.py").write_text("import requests\n")
    real_read = reachability._read_bytes

    def fake_read(path, limit):
        if Path(path).name == "bad.py":
            raise OSError("permission denied")
        return real_read(path, limit)

    monkeypatch.setattr(reachability, "_read_bytes", fake_read)
    result = _scan(tmp_path, [("requests", "PyPI")])[("PyPI", "requests")]
    assert result["state"] == "not_found"
    assert "could not be read" in result["reason"]


# ---------------------------------------------------------------- severity is never changed

@pytest.mark.parametrize("state", ["reachable", "not_found", "unknown"])
def test_severity_is_never_changed_by_reachability(state):
    annotation = {"state": state, "evidence": [], "matches": 0,
                  "files_scanned": 1, "truncated": False}
    findings = schema.to_findings([{
        "name": "requests", "version": "2.31.0",
        "findings": [{"type": "CVE", "id": "CVE-2024-0001", "severity": "high",
                      "reachability": annotation}],
    }])
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["reachability"] == annotation


def test_not_found_does_not_downgrade_a_cve_end_to_end(tmp_path):
    project, cache_dir = _vuln_project(tmp_path, source="import os\n")
    code, report = _scan_json(project, cache_dir)
    cve = [f for f in report["findings"] if f["category"] == "known-vulnerability"][0]
    assert cve["reachability"]["state"] == "not_found"
    assert cve["severity"] == "CRITICAL"  # CVSS 9.8 -- unchanged
    assert code == 1


# ---------------------------------------------------------------- CLI wiring

def test_cli_scan_annotates_by_default(tmp_path):
    project, cache_dir = _vuln_project(tmp_path)
    code, report = _scan_json(project, cache_dir)
    cve = [f for f in report["findings"] if f["category"] == "known-vulnerability"][0]
    assert cve["reachability"]["state"] == "reachable"
    assert cve["reachability"]["evidence"] == ["app.py:1"]
    assert cve["severity"] == "CRITICAL"
    assert code == 1


def test_cli_scan_no_reachability_flag_omits_the_field(tmp_path):
    project, cache_dir = _vuln_project(tmp_path)
    code, report = _scan_json(project, cache_dir, "--no-reachability")
    cve = [f for f in report["findings"] if f["category"] == "known-vulnerability"][0]
    assert "reachability" not in cve
    assert cve["severity"] == "CRITICAL"
    assert code == 1


def test_reachability_adds_no_extra_finding(tmp_path):
    """Reachability is a native field, never a second INFO finding."""
    project, cache_dir = _vuln_project(tmp_path)
    _code, report = _scan_json(project, cache_dir)
    assert len(report["findings"]) == 1
    assert report["findings"][0]["category"] == "known-vulnerability"


def test_reachability_is_attached_only_to_cve_findings(tmp_path):
    project, cache_dir = _vuln_project(tmp_path)
    cache.put_enrichment_entries("KEV", [(cache.KEV_CATALOG_KEY, {
        "fetched_at": now_iso(), "status": "ok", "detail": None,
        "cves": {"CVE-2024-0001": {"date_added": "2024-01-01"}},
    })], cache_dir=cache_dir)

    _code, report = _scan_json(project, cache_dir)
    by_category = {f["category"]: f for f in report["findings"]}
    assert "reachability" in by_category["known-vulnerability"]
    assert "reachability" not in by_category["actively-exploited"]


def test_unknown_is_attached_when_no_source_exists(tmp_path):
    project, cache_dir = _vuln_project(tmp_path, source="")
    _code, report = _scan_json(project, cache_dir)
    cve = [f for f in report["findings"] if f["category"] == "known-vulnerability"][0]
    assert cve["reachability"]["state"] == "unknown"


def test_cli_flag_defaults():
    parser = cli.build_parser()
    assert parser.parse_args(["scan", "."]).reachability is True
    assert parser.parse_args(["scan", ".", "--no-reachability"]).reachability is False
    assert parser.parse_args(["sbom", "."]).reachability is False
    assert parser.parse_args(["sbom", ".", "--reachability"]).reachability is True


def test_cli_sbom_reachability_is_opt_in(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    (project / "app.py").write_text("import requests\n")
    cache_dir = tmp_path / "cache"

    def run(*extra: str) -> dict:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["sbom", str(project), "--cache-dir", str(cache_dir), *extra])
        assert code == 0
        return json.loads(out.getvalue())

    default_component = run()["components"][0]
    assert "properties" not in default_component

    annotated = run("--reachability")["components"][0]
    assert {"name": "vsac:reachability", "value": "reachable"} in annotated["properties"]


def test_cli_sbom_spdx_reachability_comment(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    (project / "app.py").write_text("import requests\n")
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["sbom", str(project), "--format", "spdx", "--reachability",
                         "--cache-dir", str(tmp_path / "cache")])
    assert code == 0
    doc = json.loads(out.getvalue())
    package = [p for p in doc["packages"] if p["name"] == "requests"][0]
    assert package["comment"].startswith("vsac reachability: reachable")
