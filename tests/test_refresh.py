"""Refresh regressions: VS-01 (unpinned lookup), VS-02 (OSV ecosystem), VS-12 (exit), VS-15 (version), VS-23 (robustness)."""

from __future__ import annotations

import io
import contextlib
from pathlib import Path

import pytest

import vsac
from vsac import cache, cli, refresh, scan, schema


class FakeResponse:
    def __init__(self, status_code=200, payload=None, raise_on_json=False):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self._raise_on_json = raise_on_json

    def json(self):
        if self._raise_on_json:
            raise ValueError("Expecting value: line 1 column 1 (char 0)")
        return self._payload


# ---------------------------------------------------------------- VS-01

def test_vs01_unpinned_osv_lookup_is_not_recorded_ok(monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("OSV must not be queried for a package with no version")

    monkeypatch.setattr(refresh.requests, "post", no_network)
    assert refresh._fetch_osv("requests", None) == ([], "unpinned")


def test_vs01_unpinned_entry_scans_as_non_scored_not_clean(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    monkeypatch.setattr(refresh, "_fetch_registry", lambda name, eco: (None, "ok"))
    refresh.refresh_packages([("requests", None)], ecosystem="PyPI", cache_dir=cache_dir)

    entry = cache.get_entry("requests", None, cache_dir=cache_dir)
    assert entry["osv_status"] == "unpinned"

    result = scan.scan_one_package("requests", None, cache_dir=cache_dir)
    finding = result["findings"][0]
    assert finding["type"] == "lookup_error" and finding["unpinned"] is True

    envelope = schema.to_findings([result])
    assert envelope[0]["non_scored"] is True


def test_vs01_unpinned_dependency_fails_closed_end_to_end(tmp_path, capsys):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests>=2.31\n")
    cache_dir = tmp_path / "cache"
    cache.put_entry("requests", None, {
        "osv_vulns": [], "osv_status": "unpinned",
        "registry_meta": None, "registry_status": "ok",
    }, cache_dir=cache_dir)

    code = cli.main(["scan", str(project), "--cache-dir", str(cache_dir), "--json", "--gate", "CRITICAL"])
    assert code == 1, "an unpinned dependency must never pass a gate as clean"


# ---------------------------------------------------------------- VS-02

@pytest.mark.parametrize("vsac_ecosystem,osv_ecosystem", [
    ("PyPI", "PyPI"),
    ("npm", "npm"),
    ("rust", "crates.io"),
])
def test_vs02_osv_ecosystem_mapping(monkeypatch, vsac_ecosystem, osv_ecosystem):
    captured = {}

    def fake_post(url, json=None, headers=None, timeout=None):
        captured["ecosystem"] = json["package"]["ecosystem"]
        return FakeResponse(payload={"vulns": []})

    monkeypatch.setattr(refresh.requests, "post", fake_post)
    refresh._fetch_osv("pkg", "1.0.0", ecosystem=vsac_ecosystem)
    assert captured["ecosystem"] == osv_ecosystem


def test_vs02_rust_never_sends_rust_to_osv(monkeypatch):
    sent = []

    def fake_post(url, json=None, headers=None, timeout=None):
        sent.append(json["package"]["ecosystem"])
        return FakeResponse(payload={"vulns": []})

    monkeypatch.setattr(refresh.requests, "post", fake_post)
    refresh._fetch_osv("serde", "1.0.0", ecosystem="rust")
    assert "rust" not in sent


# ---------------------------------------------------------------- VS-12

def test_vs12_refresh_exits_nonzero_when_all_fetches_fail(tmp_path, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([], "error"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "error"))

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(tmp_path / "cache")])
    assert code == 1


def test_vs12_refresh_exits_zero_when_fetches_succeed(tmp_path, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([], "ok"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "ok"))

    with contextlib.redirect_stdout(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(tmp_path / "cache")])
    assert code == 0


# ---------------------------------------------------------------- VS-15

def test_vs15_version_has_one_source():
    assert refresh.TOOL_VERSION == vsac.__version__
    assert refresh.TOOL_VERSION == vsac._version.__version__

    # No stray hard-coded version literals in the package source.
    package_dir = Path(vsac.__file__).parent
    for path in package_dir.glob("*.py"):
        if path.name == "_version.py":
            continue
        text = path.read_text(encoding="utf-8")
        assert "0.1.0" not in text, f"stale hard-coded version in {path.name}"


def test_vs15_sbom_reports_real_version(tmp_path):
    from vsac import sbom
    doc = sbom.build_sbom([], ecosystem="PyPI", product_name="proj", cache_dir=tmp_path)
    assert doc["metadata"]["tools"]["components"][0]["version"] == vsac.__version__

    spdx = sbom.build_sbom([], ecosystem="PyPI", product_name="proj", fmt="spdx", cache_dir=tmp_path)
    assert spdx["creationInfo"]["creators"] == [f"Tool: vsac-{vsac.__version__}"]


# ---------------------------------------------------------------- VS-23

def test_vs23_osv_retries_on_connection_error(monkeypatch):
    attempts = {"n": 0}

    def failing_post(*args, **kwargs):
        attempts["n"] += 1
        raise refresh.requests.RequestException("connection reset")

    monkeypatch.setattr(refresh.requests, "post", failing_post)
    monkeypatch.setattr(refresh.time, "sleep", lambda seconds: None)

    assert refresh._fetch_osv("pkg", "1.0.0") == ([], "error")
    assert attempts["n"] == 3, "OSV fetch should use the same 3-attempt retry as registries"


def test_vs23_osv_non_json_200_is_error_not_crash(monkeypatch):
    monkeypatch.setattr(refresh.requests, "post",
                        lambda *a, **k: FakeResponse(200, raise_on_json=True))
    assert refresh._fetch_osv("pkg", "1.0.0") == ([], "error")


def test_vs23_registry_non_json_200_is_error_not_crash(monkeypatch):
    monkeypatch.setattr(refresh.requests, "get",
                        lambda *a, **k: FakeResponse(200, raise_on_json=True))
    monkeypatch.setattr(refresh.time, "sleep", lambda seconds: None)
    assert refresh._fetch_pypi("requests") == (None, "error")


def test_vs23_registry_non_object_json_is_error_not_crash(monkeypatch):
    monkeypatch.setattr(refresh.requests, "get",
                        lambda *a, **k: FakeResponse(200, payload=["not", "a", "dict"]))
    assert refresh._fetch_pypi("requests") == (None, "error")


def test_vs23_crates_user_agent_is_honest(monkeypatch):
    captured = {}

    def fake_get(url, headers=None, timeout=None):
        captured["ua"] = headers["User-Agent"]
        return FakeResponse(payload={"versions": []})

    monkeypatch.setattr(refresh.requests, "get", fake_get)
    refresh._fetch_crates("serde")
    assert "XBOM" not in captured["ua"]
    assert f"vsac/{vsac.__version__}" in captured["ua"]


# ---------------------------------------------------------------- VS-28

def test_vs28_dead_pypi_version_endpoint_removed():
    assert not hasattr(refresh, "PYPI_VER_API")


# ---------------------------------------------------------------- VS-12 re-verification

def test_vs12_refresh_exits_nonzero_when_http_is_unreachable(tmp_path, monkeypatch):
    """Total network failure via the real fetch path (not stubbed fetch functions)."""
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")

    def unreachable(*args, **kwargs):
        raise refresh.requests.RequestException("network unreachable (forced)")

    monkeypatch.setattr(refresh.requests, "get", unreachable)
    monkeypatch.setattr(refresh.requests, "post", unreachable)
    monkeypatch.setattr(refresh.time, "sleep", lambda seconds: None)

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(tmp_path / "cache")])
    assert code == 1


def test_vs12_refresh_exits_nonzero_on_partial_failure(tmp_path, monkeypatch):
    """Any failed fetch (not just all of them) is an honest failure."""
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n")
    monkeypatch.setattr(refresh, "_fetch_osv", lambda *a, **k: ([], "ok"))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda *a, **k: (None, "error"))

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(tmp_path / "cache")])
    assert code == 1


def test_vs12_refresh_with_nothing_to_refresh_is_not_success(tmp_path):
    """An empty manifest must not exit 0 pretending the refresh happened."""
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("# no dependencies\n")

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(tmp_path / "cache")])
    assert code == 2


# ---------------------------------------------------------------- installed-version resolution

def test_refresh_range_installed_records_concrete_version(tmp_path, monkeypatch):
    from vsac import parsers
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("jsonschema>=4.20,<5.0\n")
    cache_dir = tmp_path / "cache"

    monkeypatch.setattr(parsers, "resolve_installed_version",
                        lambda name: "4.26.0" if name == "jsonschema" else None)
    queried = []
    monkeypatch.setattr(refresh, "_fetch_osv",
                        lambda name, version, ecosystem="PyPI": (queried.append((name, version)) or ([], "ok")))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda name, eco: (None, "ok"))

    with contextlib.redirect_stdout(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(cache_dir)])
    assert code == 0
    assert queried == [("jsonschema", "4.26.0")]
    assert cache.get_entry("jsonschema", "4.26.0", cache_dir=cache_dir)["osv_status"] == "ok"
    assert cache.get_entry("jsonschema", None, cache_dir=cache_dir) is None


def test_refresh_range_not_installed_records_unpinned_never_ok(tmp_path, monkeypatch):
    from vsac import parsers
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("jsonschema>=4.20,<5.0\n")
    cache_dir = tmp_path / "cache"

    monkeypatch.setattr(parsers, "resolve_installed_version", lambda name: None)
    monkeypatch.setattr(refresh.requests, "post",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("OSV must not be queried")))
    monkeypatch.setattr(refresh, "_fetch_registry", lambda name, eco: (None, "ok"))

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["refresh", str(project), "--cache-dir", str(cache_dir)])
    assert code == 0
    entry = cache.get_entry("jsonschema", None, cache_dir=cache_dir)
    assert entry["osv_status"] == "unpinned"
    assert entry["osv_status"] != "ok"
