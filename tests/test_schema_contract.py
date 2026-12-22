"""Envelope-contract regressions: VS-14 (--json conforms to the suite schema/categories)."""

from __future__ import annotations

import io
import json
import contextlib
import os
from pathlib import Path

import jsonschema
import pytest

from vsac import cache, cli
from tests.support import make_entry, vuln, write_cache

FIXTURES = Path(__file__).parent / "fixtures"
# GOSSAMER_SCHEMA_DIR lets a multi-repo checkout (or an installed suite) be
# the contract source instead of the vendored copy; the vendored copy stays
# as the hermetic default for CI. Refresh it with
# `gossamer export-schema --dest tests/fixtures`.
SCHEMA_DIR = Path(os.environ.get("GOSSAMER_SCHEMA_DIR", FIXTURES))
ENVELOPE_SCHEMA = json.loads((SCHEMA_DIR / "finding-envelope.schema.json").read_text())
CATEGORIES = {c["slug"] for c in json.loads((SCHEMA_DIR / "categories.json").read_text())["categories"]}


def _full_report(tmp_path: Path) -> dict:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("\n".join([
        "vuln-pkg==1.0.0",
        "outdated-pkg==1.0.0",
        "stale-pkg==1.0.0",
        "slop-pkg==1.0.0",
        "error-pkg==1.0.0",
        "missing-pkg==1.0.0",
    ]) + "\n")

    cache_dir = tmp_path / "cache"
    # Enrichment for the vuln-pkg CVE: KEV (actively exploited) + EPSS.
    cache.put_enrichment_entries("KEV", [(cache.KEV_CATALOG_KEY, {
        "status": "ok", "cves": {"CVE-2024-0001": {"date_added": "2024-01-01"}},
    })], cache_dir=cache_dir)
    cache.put_enrichment_entries("EPSS", [("CVE-2024-0001", {
        "status": "ok", "epss": 0.5, "percentile": 0.9,
    })], cache_dir=cache_dir)
    write_cache(cache_dir, "PyPI", {
        "vuln-pkg@1.0.0": make_entry("vuln-pkg", "1.0.0", osv_vulns=[vuln()]),
        "outdated-pkg@1.0.0": make_entry("outdated-pkg", "1.0.0",
                                        registry_meta={"info": {"version": "2.0.0"}}),
        "stale-pkg@1.0.0": make_entry(
            "stale-pkg", "1.0.0",
            registry_meta={"releases": {"1.0.0": [{"upload_time": "2019-01-01T00:00:00"}]}},
        ),
        "slop-pkg@1.0.0": make_entry("slop-pkg", "1.0.0", registry_status="not_found"),
        "error-pkg@1.0.0": make_entry("error-pkg", "1.0.0", osv_status="error"),
    })

    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        cli.main(["scan", str(project), "--cache-dir", str(cache_dir), "--json"])
    return json.loads(out.getvalue())


def test_vs14_json_output_validates_against_suite_envelope(tmp_path):
    report = _full_report(tmp_path)
    jsonschema.validate(instance=report, schema=ENVELOPE_SCHEMA)


def test_vs14_all_emitted_categories_are_registered(tmp_path):
    report = _full_report(tmp_path)
    emitted = {f["category"] for f in report["findings"]}
    assert emitted == {
        "known-vulnerability", "actively-exploited", "dependency-outdated",
        "dependency-stale", "slopsquatting", "lookup-error", "coverage-gap",
    }
    assert emitted <= CATEGORIES


def test_vs14_summary_matches_findings(tmp_path):
    report = _full_report(tmp_path)
    summary = report["summary"]
    assert summary["total"] == len(report["findings"])
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert summary[severity] == sum(1 for f in report["findings"] if f["severity"] == severity)
    assert summary["non_scored_count"] == sum(1 for f in report["findings"] if f.get("non_scored"))


def test_vs14_finding_ids_are_unique_and_well_formed(tmp_path):
    report = _full_report(tmp_path)
    ids = [f["id"] for f in report["findings"]]
    assert len(ids) == len(set(ids))
    for finding_id in ids:
        assert finding_id.startswith("VS-")


@pytest.mark.parametrize("fixture_name", ["finding-envelope.schema.json", "categories.json"])
def test_vs14_vendored_contract_has_not_drifted(fixture_name):
    live = Path(os.environ.get(
        "GOSSAMER_SCHEMA_DIR",
        Path(__file__).resolve().parents[2] / "gossamer-suite" / "schema"))
    suite_schema = live / fixture_name
    if not suite_schema.exists():
        pytest.skip("gossamer-suite checkout not present (CI runs with the vendored copy)")
    assert suite_schema.read_text(encoding="utf-8") == (FIXTURES / fixture_name).read_text(encoding="utf-8")
