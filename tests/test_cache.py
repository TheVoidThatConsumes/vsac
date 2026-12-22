"""Cache regressions: VS-03 (per-package reload), VS-04 (malformed/expired), VS-05 (concurrency), VS-16 (key normalization)."""

from __future__ import annotations

import json
import multiprocessing
import time
from pathlib import Path

import pytest

from vsac import cache, scan, sbom, schema
from tests.support import make_entry, old_timestamp, write_cache, write_raw_cache


# ---------------------------------------------------------------- VS-03

def test_vs03_scan_loads_cache_once_per_run(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {f"pkg{i}@1.0": make_entry(f"pkg{i}", "1.0") for i in range(50)})

    loads: dict[str, int] = {}
    real_load = cache._load_path

    def counting_load(path):
        loads[Path(path).name] = loads.get(Path(path).name, 0) + 1
        return real_load(path)

    monkeypatch.setattr(cache, "_load_path", counting_load)
    packages = [(f"pkg{i}", "1.0") for i in range(50)]
    scan.scan_packages(packages, ecosystem="PyPI", cache_dir=cache_dir)

    assert loads["PyPI.json"] == 1, "scan must load the package cache once per run, not once per package"
    assert loads.get("KEV.json", 0) <= 1
    assert loads.get("EPSS.json", 0) <= 1


def test_vs03_sbom_loads_cache_once_per_run(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {"requests@2.31.0": make_entry()})

    loads = {"n": 0}
    real_load = cache._load_path

    def counting_load(path):
        loads["n"] += 1
        return real_load(path)

    monkeypatch.setattr(cache, "_load_path", counting_load)
    sbom.build_sbom([("requests", "2.31.0")] * 20, ecosystem="PyPI",
                    product_name="proj", cache_dir=cache_dir)

    assert loads["n"] == 1


def test_vs03_large_cache_scan_is_fast(tmp_path):
    """1000 deps against a 5000-entry cache used to take ~30s (one parse per dep)."""
    cache_dir = tmp_path / "cache"
    entries = {f"pkg{i}@1.0": make_entry(f"pkg{i}", "1.0") for i in range(5000)}
    path = cache._cache_file("PyPI", cache_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"format_version": 2, "entries": entries}))

    t0 = time.monotonic()
    scan.scan_packages([(f"pkg{i}", "1.0") for i in range(1000)], ecosystem="PyPI", cache_dir=cache_dir)
    elapsed = time.monotonic() - t0

    # Generous bound: the fixed version is ~0.1s here; the bug was ~30s.
    assert elapsed < 5.0, f"scan took {elapsed:.2f}s -- cache is being reloaded per package again?"


# ---------------------------------------------------------------- VS-04

def test_vs04_hand_written_empty_entry_is_not_clean(tmp_path):
    cache_dir = tmp_path / "cache"
    write_raw_cache(cache_dir, "PyPI", {"requests@2.31.0": {}})

    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert entry is None and reason

    result = scan.scan_one_package("requests", "2.31.0", cache_dir=cache_dir)
    assert result["findings"][0]["type"] == "lookup_error"
    assert result["findings"][0]["cache_invalid"] is True


def test_vs04_expired_entry_is_not_clean(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "requests@2.31.0": make_entry(fetched_at=old_timestamp(cache.MAX_ENTRY_AGE_DAYS + 10)),
    })

    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert entry is None and "days old" in reason


def test_vs04_future_timestamp_rejected(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {"requests@2.31.0": make_entry(fetched_at=old_timestamp(-5))})
    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert entry is None and "future" in reason


def test_vs04_missing_fetched_at_rejected(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {"requests@2.31.0": make_entry(fetched_at=None)})
    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert entry is None and "fetched_at" in reason


def test_vs04_unknown_osv_status_rejected(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {"requests@2.31.0": make_entry(osv_status="skipped")})
    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert entry is None and "osv_status" in reason


def test_vs04_newer_cache_format_refused(tmp_path):
    cache_dir = tmp_path / "cache"
    write_raw_cache(cache_dir, "PyPI", {"format_version": 99, "entries": {
        "requests@2.31.0": make_entry(),
    }})
    assert cache.load_ecosystem_cache("PyPI", cache_dir) == {}
    result = scan.scan_one_package("requests", "2.31.0", cache_dir=cache_dir)
    assert result["findings"][0]["type"] == "coverage-gap"


def test_vs04_legacy_unversioned_cache_still_reads(tmp_path):
    cache_dir = tmp_path / "cache"
    write_raw_cache(cache_dir, "PyPI", {"requests@2.31.0": make_entry()})
    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert reason is None and entry is not None


def test_vs04_mis_keyed_entry_refused(tmp_path):
    """An entry claiming another package must not attribute its vulns to this key."""
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {"requests@2.31.0": make_entry("flask", "2.0")})
    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert entry is None and "mismatched identity" in reason


# ---------------------------------------------------------------- VS-05

def _concurrent_writer(cache_dir: str, start: int, count: int) -> None:
    for i in range(start, start + count):
        cache.put_entry(f"pkg{i}", "1.0", make_entry(f"pkg{i}", "1.0"), cache_dir=Path(cache_dir))


def test_vs05_concurrent_writes_merge(tmp_path):
    cache_dir = tmp_path / "cache"
    procs = [multiprocessing.Process(target=_concurrent_writer, args=(str(cache_dir), i * 25, 25))
             for i in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=60)

    data = cache.load_ecosystem_cache("PyPI", cache_dir)
    assert len(data) == 100, f"lost updates: {len(data)}/100 entries survived"


def test_vs05_write_is_atomic_on_crash(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    cache.put_entry("requests", "2.31.0", make_entry(), cache_dir=cache_dir)
    before = cache._cache_file("PyPI", cache_dir).read_text()

    def boom(*args, **kwargs):
        raise RuntimeError("simulated crash while serializing")

    monkeypatch.setattr(cache.json, "dumps", boom)
    with pytest.raises(RuntimeError):
        cache.put_entry("flask", "2.0", make_entry("flask", "2.0"), cache_dir=cache_dir)

    # The old file is intact and still valid JSON -- no truncation.
    after = cache._cache_file("PyPI", cache_dir).read_text()
    assert after == before
    assert cache.lookup("requests", "2.31.0", cache_dir=cache_dir)[0] is not None
    # No temp files left behind.
    assert not list((cache_dir).glob("*.tmp"))


# ---------------------------------------------------------------- VS-16

def test_vs16_pypi_name_normalized(tmp_path):
    cache_dir = tmp_path / "cache"
    cache.put_entry("typing_extensions", "4.0.0", make_entry("typing_extensions", "4.0.0"),
                    cache_dir=cache_dir)
    entry, reason = cache.lookup("typing-extensions", "4.0.0", cache_dir=cache_dir)
    assert reason is None and entry is not None
    assert cache._cache_key("Typing.Extensions", "4.0.0") == cache._cache_key("typing-extensions", "4.0.0")


def test_vs16_rust_name_normalized(tmp_path):
    cache_dir = tmp_path / "cache"
    cache.put_entry("foo_bar", "1.0", make_entry("foo_bar", "1.0"), ecosystem="rust", cache_dir=cache_dir)
    entry, reason = cache.lookup("foo-bar", "1.0", ecosystem="rust", cache_dir=cache_dir)
    assert reason is None and entry is not None


# ---------------------------------------------------------------- VS-01/VS-04 follow-up

def test_vs04_legacy_ok_entry_for_unpinned_dep_is_not_clean(tmp_path):
    """Old caches recorded osv_status 'ok' for version-less deps; never trust that."""
    cache_dir = tmp_path / "cache"
    write_raw_cache(cache_dir, "PyPI", {
        "requests@None": make_entry("requests", None, osv_status="ok"),
    })
    entry, reason = cache.lookup("requests", None, cache_dir=cache_dir)
    assert entry is None and "unpinned" in reason

    result = scan.scan_one_package("requests", None, cache_dir=cache_dir)
    assert result["findings"][0]["type"] == "lookup_error"
    assert schema.to_findings([result])[0]["non_scored"] is True


def test_vs04_malformed_osv_aliases_is_lookup_error_not_crash(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "requests@2.31.0": make_entry(osv_vulns=[{"id": "X", "aliases": 5}]),
    })
    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert entry is None and "aliases" in reason
    result = scan.scan_one_package("requests", "2.31.0", cache_dir=cache_dir)
    assert result["findings"][0]["cache_invalid"] is True


def test_vs04_malformed_registry_nested_field_is_lookup_error_not_crash(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "requests@2.31.0": make_entry(registry_meta={"releases": {"1.0": "not-a-list"}}),
    })
    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert entry is None and "releases" in reason
    result = scan.scan_one_package("requests", "2.31.0", cache_dir=cache_dir)
    assert result["findings"][0]["cache_invalid"] is True


def test_vs04_nested_malformed_metadata_guarded_at_consumers():
    """Library callers can bypass cache validation; consumers still must not crash."""
    from vsac import slopsquat
    assert slopsquat.registry_dates({"releases": {"1.0": "nope"}}, "PyPI") == []
    assert slopsquat.registry_dates({"time": "nope"}, "npm") == []
    assert slopsquat.registry_dates({"versions": "nope"}, "rust") == []
    assert sbom._license_from_registry({"info": "nope"}, "PyPI", "1.0") is None
    assert sbom._license_from_registry({"versions": "nope"}, "npm", "1.0") is None
    assert scan._extract_cve_findings([{"aliases": 5, "id": "X"}])[0]["type"] == "CVE"


# ---------------------------------------------------------------- license fields (VS-I6)

def test_vs_i6_npm_heterogeneous_license_fields_are_usable(tmp_path):
    """Old npm packages carry license as an object, or a list via `licenses`."""
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "npm", {
        "old-pkg@1.0": make_entry("old-pkg", "1.0", registry_meta={
            "versions": {"1.0": {
                "license": {"type": "MIT", "url": "https://example.invalid"},
                "licenses": [{"type": "MIT"}, "Apache-2.0"],
            }},
        }),
    })
    entry, reason = cache.lookup("old-pkg", "1.0", ecosystem="npm", cache_dir=cache_dir)
    assert reason is None and entry is not None


def test_vs_i6_npm_invalid_license_type_fails_closed(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "npm", {
        "bad-pkg@1.0": make_entry("bad-pkg", "1.0", registry_meta={
            "versions": {"1.0": {"license": 42}},
        }),
    })
    entry, reason = cache.lookup("bad-pkg", "1.0", ecosystem="npm", cache_dir=cache_dir)
    assert entry is None and "license" in reason


def test_vs_i6_pypi_non_string_license_fails_closed(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "requests@2.31.0": make_entry(registry_meta={"info": {"license": 42}}),
    })
    entry, reason = cache.lookup("requests", "2.31.0", cache_dir=cache_dir)
    assert entry is None and "license" in reason


def test_vs_i6_rust_non_string_license_fails_closed(tmp_path):
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "rust", {
        "serde@1.0.0": make_entry("serde", "1.0.0", registry_meta={
            "versions": [{"num": "1.0.0", "license": ["MIT"]}],
        }),
    })
    entry, reason = cache.lookup("serde", "1.0.0", ecosystem="rust", cache_dir=cache_dir)
    assert entry is None and "license" in reason
