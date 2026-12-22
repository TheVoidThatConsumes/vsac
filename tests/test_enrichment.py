"""Enrichment regressions (VS-I2): KEV and EPSS are separate, never multiplied.

KEV is a fact (actively exploited) and EPSS is a probability -- both are
reported alongside CVSS, never folded into it or into each other. Missing
enrichment is optional (not a coverage gap); unusable enrichment is an INFO
lookup-error, never a silent "not in KEV" / "EPSS 0".
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import pytest

from vsac import cache, cli, cvss, refresh, scan, schema
from tests.support import make_entry, now_iso, old_timestamp, vuln, write_cache

CVE = "CVE-2024-0001"
CVSS_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"   # 9.8
CVSS_MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"     # 4.3-ish


class FakeResponse:
    def __init__(self, status_code=200, payload=None, raise_on_json=False):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self._raise_on_json = raise_on_json

    def json(self):
        if self._raise_on_json:
            raise ValueError("Expecting value: line 1 column 1 (char 0)")
        return self._payload


# ------------------------------------------------------------------ helpers

def _seed_package(cache_dir: Path, cve: str = CVE, vector: str = CVSS_CRITICAL,
                  name: str = "requests", version: str = "2.31.0") -> None:
    write_cache(cache_dir, "PyPI", {
        f"{name}@{version}": make_entry(name, version, osv_vulns=[vuln(cve, vector)]),
    })


def _seed_kev(cache_dir: Path, cves=(CVE,), **overrides) -> None:
    entry = {
        "fetched_at": now_iso(),
        "status": "ok",
        "detail": None,
        "cves": {cve: {"date_added": "2024-01-01", "vendor_project": "acme"} for cve in cves},
    }
    entry.update(overrides)
    cache.put_enrichment_entries("KEV", [(cache.KEV_CATALOG_KEY, entry)], cache_dir=cache_dir)


def _seed_epss(cache_dir: Path, cve: str = CVE, epss: float = 0.91,
               percentile: float = 0.99, **overrides) -> None:
    entry = {
        "fetched_at": now_iso(),
        "status": "ok",
        "epss": epss,
        "percentile": percentile,
        "model_version": "v2023.03.01",
        "score_date": "2024-01-01",
    }
    entry.update(overrides)
    cache.put_enrichment_entries("EPSS", [(cve, entry)], cache_dir=cache_dir)


def _scan(cache_dir: Path, name: str = "requests", version: str = "2.31.0") -> dict:
    return scan.scan_one_package(name, version, cache_dir=cache_dir)


def _types(result: dict) -> list[str]:
    return [f["type"] for f in result["findings"]]


# ------------------------------------------------------------------ KEV

def test_kev_hit_emits_actively_exploited_high_finding_first(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)
    _seed_kev(cache_dir)

    result = _scan(cache_dir)
    assert _types(result) == ["KEV", "CVE"], "KEV signal must be ordered before the base CVE"

    kev_finding = result["findings"][0]
    assert kev_finding["id"] == CVE
    assert kev_finding["severity"] == "high"
    assert kev_finding["source"] == "CISA KEV"

    envelope = schema.to_findings([result])
    kev_env = envelope[0]
    assert kev_env["category"] == "actively-exploited"
    assert kev_env["severity"] == "HIGH"
    assert kev_env["cve"] == CVE
    assert kev_env["source"] == "CISA KEV"
    assert not kev_env.get("non_scored")

    # The base CVE keeps its own CVSS-derived severity untouched, and is
    # marked as KEV-enriched (a separate field from the KEV finding).
    cve_finding = result["findings"][1]
    assert cve_finding["kev"] is True
    cve_env = envelope[1]
    assert cve_env["category"] == "known-vulnerability"
    assert cve_env["severity"] == "CRITICAL"
    assert cve_env["kev"] is True


def test_kev_miss_emits_no_kev_finding(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)
    _seed_kev(cache_dir, cves=("CVE-2020-9999",))

    result = _scan(cache_dir)
    assert _types(result) == ["CVE"]
    assert "kev" not in result["findings"][0]


def test_kev_and_epss_absent_are_not_coverage_gaps(tmp_path):
    """Optional enrichment: no KEV/EPSS cache must not add a gap or an error."""
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)

    result = _scan(cache_dir)
    assert _types(result) == ["CVE"]
    assert not any(f["type"] == "coverage-gap" for f in result["findings"])
    assert not any(f["type"] == "enrichment_error" for f in result["findings"])


def test_expired_kev_catalog_is_info_error_not_a_miss(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)
    _seed_kev(cache_dir, cves=(), fetched_at=old_timestamp(cache.MAX_ENTRY_AGE_DAYS + 5))

    result = _scan(cache_dir)
    types = _types(result)
    assert "KEV" not in types, "expired catalog must never be read as a KEV miss/hit"
    assert "enrichment_error" in types
    err = next(f for f in result["findings"] if f["type"] == "enrichment_error")
    assert "days old" in err["detail"]

    envelope = schema.to_findings([result])
    err_env = next(f for f in envelope if f["category"] == "lookup-error")
    assert err_env["severity"] == "INFO"
    assert not err_env.get("non_scored"), "optional enrichment must not fail closed like a gap"


def test_failed_kev_catalog_is_not_a_miss(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)
    _seed_kev(cache_dir, cves={}, status="error", detail="CISA KEV catalog fetch failed")

    result = _scan(cache_dir)
    assert "KEV" not in _types(result)
    assert "enrichment_error" in _types(result)


def test_malformed_kev_catalog_is_rejected(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_kev(cache_dir, cves={"not-a-cve": {}})
    record, reason = cache.lookup_kev(CVE, cache_dir=cache_dir)
    assert record is None and "invalid CVE id" in reason


def test_kev_catalog_rejects_non_canonical_cve_key(tmp_path):
    """Cache validation uses the same canonical CVE check as the fetch filter."""
    cache_dir = tmp_path / "cache"
    _seed_kev(cache_dir, cves={"CVE-2024-0001?x=1": {}})
    record, reason = cache.lookup_kev(CVE, cache_dir=cache_dir)
    assert record is None and "invalid CVE id" in reason


def test_non_dict_osv_entry_is_lookup_error():
    """Regression: the non-dict branch must not reference a removed list."""
    findings = scan._extract_cve_findings([42])
    assert len(findings) == 1
    assert findings[0]["type"] == "lookup_error"
    assert "non-dict" in findings[0]["detail"]


# ------------------------------------- unusable enrichment files are not misses

def test_corrupt_enrichment_file_is_reported(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)
    (cache_dir / "KEV.json").write_text("{ this is not json", encoding="utf-8")

    entries, reason = cache.load_enrichment_cache("KEV", cache_dir)
    assert entries == {} and "corrupt" in reason

    result = _scan(cache_dir)
    assert "enrichment_error" in _types(result)
    assert "KEV" not in _types(result)


def test_null_catalog_is_reported_not_a_miss(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)
    cache_dir.mkdir(exist_ok=True)
    (cache_dir / "KEV.json").write_text(json.dumps({
        "format_version": cache.CACHE_FORMAT_VERSION,
        "entries": {cache.KEV_CATALOG_KEY: None},
    }), encoding="utf-8")

    record, reason = cache.lookup_kev(CVE, cache_dir=cache_dir)
    assert record is None and reason
    assert "enrichment_error" in _types(_scan(cache_dir))


def test_non_object_entries_is_reported(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    (cache_dir / "EPSS.json").write_text(json.dumps({
        "format_version": cache.CACHE_FORMAT_VERSION,
        "entries": ["not", "an", "object"],
    }), encoding="utf-8")

    entries, reason = cache.load_enrichment_cache("EPSS", cache_dir)
    assert entries == {} and "entries" in reason


# ------------------------------------------------------------------ EPSS

def test_epss_hit_attaches_separate_metadata(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)
    _seed_epss(cache_dir, epss=0.91, percentile=0.99)

    v = vuln(CVE, CVSS_CRITICAL)
    expected_severity = cvss.severity_for_vuln(v)

    result = _scan(cache_dir)
    cve_finding = next(f for f in result["findings"] if f["type"] == "CVE")
    assert cve_finding["severity"] == expected_severity
    assert cve_finding["epss"] == 0.91
    assert cve_finding["epss_percentile"] == 0.99
    assert cve_finding["epss_source"] == "FIRST.org EPSS"
    assert cve_finding["epss_date"] == "2024-01-01"

    envelope = schema.to_findings([result])[0]
    assert envelope["severity"] == "CRITICAL"
    assert envelope["epss"] == 0.91
    assert envelope["epss_percentile"] == 0.99
    assert envelope["epss_date"] == "2024-01-01"


def test_epss_miss_attaches_nothing(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)

    result = _scan(cache_dir)
    assert "epss" not in result["findings"][0]


def test_expired_epss_entry_is_info_error_not_zero(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir)
    _seed_epss(cache_dir, fetched_at=old_timestamp(cache.MAX_ENTRY_AGE_DAYS + 5))

    result = _scan(cache_dir)
    cve_finding = next(f for f in result["findings"] if f["type"] == "CVE")
    assert "epss" not in cve_finding, "expired data must never be read as a (zero) score"
    assert "enrichment_error" in _types(result)


def test_invalid_epss_score_is_rejected(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_epss(cache_dir, epss=1.5)
    entry, reason = cache.lookup_epss(CVE, cache_dir=cache_dir)
    assert entry is None and "invalid epss score" in reason


def test_epss_not_found_is_no_signal_not_error(tmp_path):
    cache_dir = tmp_path / "cache"
    cache.put_enrichment_entries("EPSS", [(CVE, {"status": "not_found"})], cache_dir=cache_dir)
    entry, reason = cache.lookup_epss(CVE, cache_dir=cache_dir)
    assert (entry, reason) == (None, None)


# ------------------------------------------------------------------ no multiplication

@pytest.mark.parametrize("vector,epss", [
    (CVSS_CRITICAL, 0.01),   # EPSS must not lower a critical CVSS
    (CVSS_MEDIUM, 0.99),     # EPSS must not raise a medium CVSS
])
def test_cvss_severity_is_never_multiplied_with_epss(tmp_path, vector, epss):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir, vector=vector)
    _seed_epss(cache_dir, epss=epss)

    expected = cvss.severity_for_vuln(vuln(CVE, vector))
    result = _scan(cache_dir)
    cve_finding = next(f for f in result["findings"] if f["type"] == "CVE")

    assert cve_finding["severity"] == expected
    assert cve_finding["epss"] == epss


CVSS_LOW = "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"


def _project(tmp_path: Path) -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    return project


def _scan_cli(project: Path, cache_dir: Path, *extra: str) -> tuple[int, dict]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["scan", str(project), "--cache-dir", str(cache_dir), "--json", *extra])
    return code, json.loads(out.getvalue())


def test_kev_finding_is_scored_and_gates_at_high(tmp_path):
    """KEV is HIGH even when the CVE's own CVSS is LOW -- it must gate by default."""
    project = _project(tmp_path)
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir, vector=CVSS_LOW)
    _seed_kev(cache_dir)

    code, report = _scan_cli(project, cache_dir)
    assert any(f["category"] == "actively-exploited" for f in report["findings"])
    assert code == 1


def test_enrichment_error_is_info_scored_not_fail_closed(tmp_path):
    """Optional enrichment must not gate by default, but is a scored INFO finding."""
    project = _project(tmp_path)
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir, vector=CVSS_LOW)
    _seed_kev(cache_dir, fetched_at=old_timestamp(cache.MAX_ENTRY_AGE_DAYS + 5))

    code, report = _scan_cli(project, cache_dir)
    err = next(f for f in report["findings"] if f["id"].startswith("VS-ENRICH"))
    assert err["severity"] == "INFO" and not err.get("non_scored")
    assert code == 0, "INFO enrichment error must not fail the default HIGH gate"

    code, _ = _scan_cli(project, cache_dir, "--gate", "INFO")
    assert code == 1, "it is scored INFO, so an explicit INFO gate must catch it"


def test_kev_does_not_rewrite_cvss_severity(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir, vector=CVSS_MEDIUM)
    _seed_kev(cache_dir)
    _seed_epss(cache_dir, epss=0.99)

    expected = cvss.severity_for_vuln(vuln(CVE, CVSS_MEDIUM))
    result = _scan(cache_dir)
    cve_finding = next(f for f in result["findings"] if f["type"] == "CVE")
    kev_finding = next(f for f in result["findings"] if f["type"] == "KEV")

    assert cve_finding["severity"] == expected
    assert kev_finding["severity"] == "high"
    assert cve_finding["epss"] == 0.99


# ------------------------------------------------------------------ HTTP fetchers

def test_fetch_kev_parses_catalog(monkeypatch):
    payload = {"catalogVersion": "2024.01.01", "vulnerabilities": [{"cveID": CVE}]}
    monkeypatch.setattr(refresh.requests, "get", lambda *a, **k: FakeResponse(payload=payload))
    catalog, status = refresh._fetch_kev()
    assert status == "ok" and catalog == payload


def test_fetch_kev_retries_then_errors(monkeypatch):
    attempts = {"n": 0}

    def failing_get(*args, **kwargs):
        attempts["n"] += 1
        return FakeResponse(status_code=503)

    monkeypatch.setattr(refresh.requests, "get", failing_get)
    monkeypatch.setattr(refresh.time, "sleep", lambda seconds: None)
    assert refresh._fetch_kev() == (None, "error")
    assert attempts["n"] == 3


def test_fetch_kev_non_json_is_error(monkeypatch):
    monkeypatch.setattr(refresh.requests, "get",
                        lambda *a, **k: FakeResponse(200, raise_on_json=True))
    assert refresh._fetch_kev() == (None, "error")


def test_fetch_epss_parses_score_and_uses_cve_url(monkeypatch):
    seen = {}

    def fake_get(url, headers=None, timeout=None):
        seen["url"] = url
        return FakeResponse(payload={"data": [{"cve": CVE, "epss": "0.42", "percentile": "0.9"}]})

    monkeypatch.setattr(refresh.requests, "get", fake_get)
    item, status = refresh._fetch_epss(CVE)
    assert status == "ok" and item["epss"] == "0.42"
    assert CVE in seen["url"] and "api.first.org" in seen["url"]


def test_fetch_epss_empty_data_is_not_found(monkeypatch):
    monkeypatch.setattr(refresh.requests, "get",
                        lambda *a, **k: FakeResponse(payload={"data": []}))
    assert refresh._fetch_epss(CVE) == (None, "not_found")


def test_fetch_epss_404_is_not_found(monkeypatch):
    monkeypatch.setattr(refresh.requests, "get", lambda *a, **k: FakeResponse(status_code=404))
    assert refresh._fetch_epss(CVE) == (None, "not_found")


def test_fetch_epss_non_object_json_is_error(monkeypatch):
    monkeypatch.setattr(refresh.requests, "get",
                        lambda *a, **k: FakeResponse(payload=["not", "a", "dict"]))
    assert refresh._fetch_epss(CVE) == (None, "error")


def test_cve_id_rejects_trailing_newline():
    assert cache.is_cve_id(CVE)
    assert not cache.is_cve_id(f"{CVE}\n")
    assert not cache.is_cve_id("CVE-2024-0001?x=1")


def test_parse_epss_item_rejects_booleans():
    # bool is an int subclass: float(True) would otherwise become 1.0.
    assert refresh._parse_epss_item({"epss": True}) is None
    assert refresh._parse_epss_item({"epss": "0.5", "percentile": True}) is None
    assert refresh._parse_epss_item({"epss": "0.5", "percentile": "0.9"})["epss"] == 0.5


# ------------------------------------------------------------------ refresh integration

def test_refresh_without_cves_skips_enrichment(tmp_path, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("KEV/EPSS must not be fetched when OSV found no CVE")

    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([], "ok"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "ok"))
    monkeypatch.setattr(refresh, "_fetch_kev", no_network)
    monkeypatch.setattr(refresh, "_fetch_epss", no_network)

    summary = refresh.refresh_packages([("requests", "2.31.0")], cache_dir=tmp_path / "cache")
    assert summary["kev_errors"] == 0 and summary["epss_errors"] == 0


def test_refresh_records_kev_and_epss(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([vuln(CVE)], "ok"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "ok"))
    monkeypatch.setattr(refresh, "_fetch_kev", lambda: (
        {"vulnerabilities": [{"cveID": CVE, "dateAdded": "2024-01-01",
                              "vendorProject": "acme", "product": "widget"}]}, "ok"))
    monkeypatch.setattr(refresh, "_fetch_epss", lambda cve: (
        {"cve": cve, "epss": "0.77", "percentile": "0.98", "date": "2024-01-01"}, "ok"))

    summary = refresh.refresh_packages([("requests", "2.31.0")], cache_dir=cache_dir)
    assert summary["kev_errors"] == 0
    assert summary["epss_refreshed"] == 1 and summary["epss_errors"] == 0

    record, reason = cache.lookup_kev(CVE, cache_dir=cache_dir)
    assert reason is None and record["vendor_project"] == "acme"
    epss, reason = cache.lookup_epss(CVE, cache_dir=cache_dir)
    assert reason is None and epss["epss"] == 0.77

    result = _scan(cache_dir)
    assert "KEV" in _types(result)
    cve_finding = next(f for f in result["findings"] if f["type"] == "CVE")
    assert cve_finding["epss"] == 0.77


def test_kev_fetched_once_per_refresh_run(tmp_path, monkeypatch):
    """A polyglot repo shares one KEV fetch across its targets."""
    calls = {"n": 0}

    def fake_kev():
        calls["n"] += 1
        return {"vulnerabilities": [{"cveID": CVE, "dateAdded": "2024-01-01"}]}, "ok"

    monkeypatch.setattr(refresh, "_fetch_kev", fake_kev)
    monkeypatch.setattr(refresh, "_fetch_epss", lambda cve: (None, "not_found"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "ok"))
    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([vuln(CVE)], "ok"))

    state: dict = {}
    cache_dir = tmp_path / "cache"
    refresh.refresh_packages([("a", "1.0")], cache_dir=cache_dir, enrichment_state=state)
    refresh.refresh_packages([("b", "1.0")], cache_dir=cache_dir, enrichment_state=state)
    assert calls["n"] == 1


def test_cli_polyglot_refresh_fetches_kev_once(tmp_path, monkeypatch):
    project = tmp_path / "mixed"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    (project / "package-lock.json").write_text(json.dumps({
        "packages": {"": {}, "node_modules/lodash": {"version": "4.17.21"}},
    }))

    calls = {"n": 0}

    def fake_kev():
        calls["n"] += 1
        return {"vulnerabilities": []}, "ok"

    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([vuln(CVE)], "ok"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "ok"))
    monkeypatch.setattr(refresh, "_fetch_kev", fake_kev)
    monkeypatch.setattr(refresh, "_fetch_epss", lambda cve: (None, "not_found"))

    with contextlib.redirect_stdout(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(tmp_path / "cache")])
    assert code == 0
    assert calls["n"] == 1, "polyglot refresh must share one KEV fetch across targets"


def test_failed_kev_refresh_preserves_last_good_catalog(tmp_path, monkeypatch):
    project = _project(tmp_path)
    cache_dir = tmp_path / "cache"
    _seed_package(cache_dir, vector=CVSS_LOW)
    _seed_kev(cache_dir)

    before, reason = cache.get_kev_catalog(cache_dir)
    assert reason is None and CVE in before["cves"]
    assert _scan_cli(project, cache_dir)[0] == 1  # KEV HIGH gates despite LOW CVSS

    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([vuln(CVE, CVSS_LOW)], "ok"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "ok"))
    monkeypatch.setattr(refresh, "_fetch_kev", lambda: (None, "error"))
    monkeypatch.setattr(refresh, "_fetch_epss", lambda cve: (None, "not_found"))

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert cli.main(["refresh", str(project), "--cache-dir", str(cache_dir)]) == 1

    after, reason = cache.get_kev_catalog(cache_dir)
    assert reason is None
    assert CVE in after["cves"], "a failed refresh must not wipe the last good catalog"
    assert after["last_error"]["detail"]
    assert after["fetched_at"] == before["fetched_at"], \
        "a failed refresh must not extend the catalog's freshness"

    code, report = _scan_cli(project, cache_dir)
    assert code == 1, "the preserved KEV signal must still gate"
    assert any(f["category"] == "actively-exploited" for f in report["findings"])
    assert any(f["id"].startswith("VS-ENRICH") for f in report["findings"])


def test_refresh_failures_are_recorded_and_exit_nonzero(tmp_path, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    cache_dir = tmp_path / "cache"

    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([vuln(CVE)], "ok"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "ok"))
    monkeypatch.setattr(refresh, "_fetch_kev", lambda: (None, "error"))
    monkeypatch.setattr(refresh, "_fetch_epss", lambda cve: (None, "error"))

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(cache_dir)])
    assert code == 1, "KEV/EPSS fetch failures must exit non-zero (VS-12)"

    catalog, reason = cache.lookup_kev(CVE, cache_dir=cache_dir)
    assert catalog is None and "refresh failed" in reason
    epss, reason = cache.lookup_epss(CVE, cache_dir=cache_dir)
    assert epss is None and "refresh failed" in reason

    result = _scan(cache_dir)
    assert _types(result).count("enrichment_error") == 2


def test_refresh_success_exits_zero_with_enrichment(tmp_path, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")

    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([vuln(CVE)], "ok"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "ok"))
    monkeypatch.setattr(refresh, "_fetch_kev", lambda: ({"vulnerabilities": []}, "ok"))
    monkeypatch.setattr(refresh, "_fetch_epss", lambda cve: (None, "not_found"))

    with contextlib.redirect_stdout(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(tmp_path / "cache")])
    assert code == 0


# ------------------------------------------------------------------ offline scan

def test_offline_scan_with_empty_cache_is_coverage_gap_not_clean(tmp_path):
    results = scan.scan_packages([("requests", "2.31.0")], cache_dir=tmp_path / "empty")
    assert results[0]["findings"][0]["type"] == "coverage-gap"


def test_offline_scan_clean_cache_stays_clean_without_enrichment(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {"requests@2.31.0": make_entry()})

    results = scan.scan_packages([("requests", "2.31.0")], cache_dir=cache_dir)
    assert results[0]["findings"] == []
    assert schema.to_findings(results) == []


def test_enrichment_cache_is_versioned(tmp_path):
    cache_dir = tmp_path / "cache"
    _seed_kev(cache_dir)
    path = cache_dir / "KEV.json"
    doc = json.loads(path.read_text())
    assert doc["format_version"] == cache.CACHE_FORMAT_VERSION
    assert cache.KEV_CATALOG_KEY in doc["entries"]
    assert doc["entries"][cache.KEV_CATALOG_KEY]["fetched_at"]


def test_newer_enrichment_cache_format_is_refused_and_reported(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    (cache_dir / "KEV.json").write_text(json.dumps({"format_version": 99, "entries": {
        cache.KEV_CATALOG_KEY: {"fetched_at": now_iso(), "status": "ok", "cves": {}},
    }}))

    entries, reason = cache.load_enrichment_cache("KEV", cache_dir)
    assert entries == {}
    assert reason and "newer VSac" in reason, "a newer format must not look like 'no data'"

    # ... and the scan surfaces it instead of silently disabling KEV.
    _seed_package(cache_dir)
    assert "enrichment_error" in _types(_scan(cache_dir))
