"""
vsac/refresh.py — network-only cache writer.

This is one of exactly two places in VSac allowed to touch the network
(the other is the digest tier). Per DECISIONS.md, `vsac scan` must never
make a live call, full stop — so every fetch function that xbom's
scan_one_package called inline now lives here instead, and writes its
result into the cache via vsac.cache rather than returning it for
immediate use in a finding.

`requests` is the accepted stdlib-first exception, scoped to exactly
this module per DECISIONS.md.

OSV ecosystem names are NOT the same vocabulary as VSac's own ecosystem
labels: crates.io packages are ecosystem "crates.io" at OSV, while VSac
calls the same target "rust". That mapping happens here, at the OSV
boundary, and nowhere else.

An unpinned dependency (no exact version) cannot be matched against OSV's
version ranges. Rather than recording a fake "ok, no vulns" result, the
entry records osv_status "unpinned"; scan.py surfaces that as a
non-scored lookup error, so it can never pass a gate as clean.
"""

from __future__ import annotations

import time
from typing import Optional

import requests

from . import cache
from ._version import __version__

OSV_API = "https://api.osv.dev/v1/query"
PYPI_API = "https://pypi.org/pypi/{name}/json"
NPM_API = "https://registry.npmjs.org/{name}"
CRATES_API = "https://crates.io/api/v1/crates/{name}"

TOOL_NAME = "vsac"
TOOL_VERSION = __version__

# VSac ecosystem label -> OSV ecosystem name. Only "rust" differs; PyPI
# and npm are already spelled the OSV way. Never send the VSac label to OSV.
_OSV_ECOSYSTEM = {"rust": "crates.io"}


def _osv_ecosystem(ecosystem: str) -> str:
    return _OSV_ECOSYSTEM.get(ecosystem, ecosystem)


def _fetch_pypi(name: str):
    url = PYPI_API.format(name=name)
    for attempt in range(3):
        try:
            r = requests.get(url, timeout=10)
            if r.status_code == 200:
                try:
                    payload = r.json()
                except ValueError:
                    return None, "error"
                if not isinstance(payload, dict):
                    return None, "error"
                return payload, "ok"
            if r.status_code == 404:
                return None, "not_found"
            if r.status_code == 429 or r.status_code >= 500:
                time.sleep(0.5 * (attempt + 1))
                continue
            return None, "error"
        except requests.RequestException:
            time.sleep(0.5 * (attempt + 1))
    return None, "error"


def _fetch_npm(name: str):
    for attempt in range(3):
        try:
            r = requests.get(NPM_API.format(name=name), timeout=10)
            if r.status_code == 200:
                try:
                    payload = r.json()
                except ValueError:
                    return None, "error"
                if not isinstance(payload, dict):
                    return None, "error"
                return payload, "ok"
            if r.status_code == 404:
                return None, "not_found"
            if r.status_code == 429 or r.status_code >= 500:
                time.sleep(0.5 * (attempt + 1))
                continue
            return None, "error"
        except requests.RequestException:
            time.sleep(0.5 * (attempt + 1))
    return None, "error"


def _fetch_crates(name: str):
    headers = {"User-Agent": f"{TOOL_NAME}/{TOOL_VERSION} (+https://github.com/TheVoidThatConsumes/gossamer-suite)"}
    for attempt in range(3):
        try:
            r = requests.get(CRATES_API.format(name=name), headers=headers, timeout=10)
            if r.status_code == 200:
                try:
                    payload = r.json()
                except ValueError:
                    return None, "error"
                if not isinstance(payload, dict):
                    return None, "error"
                return payload, "ok"
            if r.status_code == 404:
                return None, "not_found"
            if r.status_code == 429 or r.status_code >= 500:
                time.sleep(0.5 * (attempt + 1))
                continue
            return None, "error"
        except requests.RequestException:
            time.sleep(0.5 * (attempt + 1))
    return None, "error"


def _fetch_osv(name: str, version: Optional[str], ecosystem: str = "PyPI"):
    """
    Query OSV for one package. Returns (vulns, status) where status is
    "ok", "error", or "unpinned".

    "unpinned" is deliberate for a missing version: OSV matches version
    ranges, so a name-only answer cannot say whether THIS dependency is
    affected. Recording "ok" with an empty vuln list would be a lie that
    scans clean; scan.py turns "unpinned" into a non-scored lookup error.
    """
    if not version:
        return [], "unpinned"

    payload = {
        "package": {"name": name, "ecosystem": _osv_ecosystem(ecosystem)},
        "version": version,
    }
    for attempt in range(3):
        try:
            r = requests.post(
                OSV_API,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=15,
            )
            if r.status_code == 200:
                try:
                    payload = r.json()
                except ValueError:
                    return [], "error"
                if not isinstance(payload, dict):
                    return [], "error"
                return payload.get("vulns", []), "ok"
            if r.status_code == 429 or r.status_code >= 500:
                # Same polite retry/backoff as the registry fetchers.
                time.sleep(0.5 * (attempt + 1))
                continue
            return [], "error"
        except requests.RequestException:
            time.sleep(0.5 * (attempt + 1))
    return [], "error"


def _fetch_registry(name: str, ecosystem: str):
    if ecosystem == "npm":
        return _fetch_npm(name)
    if ecosystem == "rust":
        return _fetch_crates(name)
    return _fetch_pypi(name)


def refresh_packages(packages: list[tuple[str, Optional[str]]], ecosystem: str = "PyPI",
                      cache_dir=cache.DEFAULT_CACHE_DIR) -> dict:
    """
    Fetch OSV + registry metadata for each (name, version) and write the
    results into the local cache. This is the only function in VSac that
    is allowed to originate from `vsac refresh` on the CLI.

    Returns a summary dict:
      {"refreshed": int, "osv_errors": int, "registry_errors": int, "unpinned": int}

    "unpinned" is not a fetch error (nothing was attempted against OSV),
    but it is a coverage limitation the CLI reports and scan turns into a
    non-scored finding.
    """
    entries = []
    osv_errors = 0
    registry_errors = 0
    unpinned = 0

    for name, version in packages:
        vulns, osv_status = _fetch_osv(name, version, ecosystem=ecosystem)
        meta, registry_status = _fetch_registry(name, ecosystem)

        if osv_status == "error":
            osv_errors += 1
        elif osv_status == "unpinned":
            unpinned += 1
        if registry_status == "error":
            registry_errors += 1

        entries.append((name, version, {
            "osv_vulns": vulns,
            "osv_status": osv_status,
            "registry_meta": meta,
            "registry_status": registry_status,
        }))

    cache.put_entries(entries, ecosystem=ecosystem, cache_dir=cache_dir)

    return {
        "refreshed": len(entries),
        "osv_errors": osv_errors,
        "registry_errors": registry_errors,
        "unpinned": unpinned,
    }
