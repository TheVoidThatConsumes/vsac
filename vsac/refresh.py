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

KEV (CISA) and EPSS (FIRST.org) are fetched here too, only when OSV
actually reported CVEs. They are written to their own cache documents and
kept as separate signals: KEV is an actively-exploited fact, EPSS is a
probability, and neither is ever multiplied into CVSS or into the other.
A failed enrichment fetch is recorded in the cache and counted in the
summary so the CLI exits non-zero (VS-12), never silently treated as
"not exploited".
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Optional

import requests

from . import cache
from ._version import __version__

OSV_API = "https://api.osv.dev/v1/query"
PYPI_API = "https://pypi.org/pypi/{name}/json"
NPM_API = "https://registry.npmjs.org/{name}"
CRATES_API = "https://crates.io/api/v1/crates/{name}"
KEV_API = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss?cve={cve}"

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


# ---------------------------------------------------------------- enrichment
#
# KEV (CISA) and EPSS (FIRST.org) are enrichment for CVEs already found in
# the OSV data -- they are fetched here, at refresh time, and cached
# separately. They are never combined with each other or with CVSS: KEV is
# an "actively exploited" fact, EPSS is a probability, and each keeps its
# own provenance all the way to the scan output.

_TOOL_HEADERS = {"User-Agent": f"{TOOL_NAME}/{TOOL_VERSION} (+https://github.com/TheVoidThatConsumes/gossamer-suite)"}

# One canonical CVE check, shared with the KEV cache validator in cache.py;
# these aliases keep this module's existing private surface.
_CVE_ID_RE = cache.CVE_ID_RE
_is_cve_id = cache.is_cve_id


def _fetch_kev():
    """
    Fetch the CISA KEV catalog. Returns (catalog, status) where status is
    "ok" or "error". Same 3-attempt retry/backoff as the other fetchers.
    """
    for attempt in range(3):
        try:
            r = requests.get(KEV_API, headers=_TOOL_HEADERS, timeout=30)
            if r.status_code == 200:
                try:
                    payload = r.json()
                except ValueError:
                    return None, "error"
                if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
                    return None, "error"
                return payload, "ok"
            if r.status_code == 429 or r.status_code >= 500:
                time.sleep(0.5 * (attempt + 1))
                continue
            return None, "error"
        except requests.RequestException:
            time.sleep(0.5 * (attempt + 1))
    return None, "error"


def _fetch_epss(cve: str):
    """
    Fetch one CVE's EPSS score. Returns (item, status) where status is
    "ok", "not_found" (FIRST has no score for this CVE -- not an error),
    or "error".
    """
    for attempt in range(3):
        try:
            r = requests.get(EPSS_API.format(cve=cve), headers=_TOOL_HEADERS, timeout=10)
            if r.status_code == 200:
                try:
                    payload = r.json()
                except ValueError:
                    return None, "error"
                if not isinstance(payload, dict):
                    return None, "error"
                data = payload.get("data")
                if not isinstance(data, list):
                    return None, "error"
                for item in data:
                    if isinstance(item, dict) and item.get("cve") == cve:
                        return item, "ok"
                return None, "not_found"
            if r.status_code == 404:
                return None, "not_found"
            if r.status_code == 429 or r.status_code >= 500:
                time.sleep(0.5 * (attempt + 1))
                continue
            return None, "error"
        except requests.RequestException:
            time.sleep(0.5 * (attempt + 1))
    return None, "error"


def _cve_ids_from_vulns(vulns: list) -> set:
    """Every CVE id an OSV vuln entry refers to (aliases plus a CVE-shaped id)."""
    cves = set()
    for v in vulns:
        if not isinstance(v, dict):
            continue
        candidates = []
        aliases = v.get("aliases")
        if isinstance(aliases, list):
            candidates.extend(a for a in aliases if isinstance(a, str))
        vuln_id = v.get("id")
        if isinstance(vuln_id, str):
            candidates.append(vuln_id)
        cves.update(c for c in candidates if _is_cve_id(c))
    return cves


def _parse_epss_item(item: dict):
    """Extract the numeric EPSS fields; None if the API sent something unusable."""
    raw_score = item.get("epss")
    raw_percentile = item.get("percentile")
    # bool is an int subclass: float(True) would launder a boolean into a
    # perfectly valid-looking 1.0 score. Reject it before conversion.
    if isinstance(raw_score, bool) or isinstance(raw_percentile, bool):
        return None
    try:
        score = float(raw_score)
        percentile = float(raw_percentile) if raw_percentile is not None else None
    except (TypeError, ValueError):
        return None
    if not 0.0 <= score <= 1.0:
        return None
    if percentile is not None and not 0.0 <= percentile <= 1.0:
        return None
    return {
        "epss": score,
        "percentile": percentile,
        "model_version": item.get("model_version"),
        "score_date": item.get("date"),
    }


def _kev_entry_from_catalog(catalog: dict) -> dict:
    """Turn a CISA catalog response into a cache entry."""
    kev_entry = {"status": "ok", "detail": None, "cves": {}}
    for item in catalog.get("vulnerabilities", []):
        if not isinstance(item, dict):
            continue
        cve = item.get("cveID")
        if not _is_cve_id(cve):
            continue
        kev_entry["cves"][cve] = {
            "vendor_project": item.get("vendorProject"),
            "product": item.get("product"),
            "vulnerability_name": item.get("vulnerabilityName"),
            "date_added": item.get("dateAdded"),
            "short_description": item.get("shortDescription"),
            "required_action": item.get("requiredAction"),
            "due_date": item.get("dueDate"),
            "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse"),
        }
    kev_entry["catalog_version"] = catalog.get("catalogVersion")
    kev_entry["date_released"] = catalog.get("dateReleased")
    return kev_entry


def _kev_error_entry(cache_dir) -> dict:
    """
    Cache entry for a failed KEV fetch.

    A still-fresh previous catalog is preserved (its fetched_at included,
    so MAX_ENTRY_AGE_DAYS keeps applying) and the failure is recorded in
    `last_error` -- never by wiping known-exploited CVEs, which would make
    a gating KEV HIGH finding silently disappear. With no usable previous
    catalog the entry is an explicit error.
    """
    previous, _reason = cache.get_kev_catalog(cache_dir)
    if previous is not None:
        entry = dict(previous)
        entry["last_error"] = {
            "detail": "CISA KEV catalog fetch failed",
            "at": datetime.now(timezone.utc).isoformat(),
        }
        return entry
    return {
        "status": "error",
        "detail": "CISA KEV catalog fetch failed",
        "cves": {},
    }


def refresh_enrichment(cve_ids, cache_dir=cache.DEFAULT_CACHE_DIR,
                       state: Optional[dict] = None) -> dict:
    """
    Fetch the KEV catalog once and EPSS for each CVE, writing each into its
    own versioned cache document. Returns:

      {"kev_errors": int, "epss_refreshed": int,
       "epss_not_found": int, "epss_errors": int}

    `state` lets one CLI refresh run share the KEV fetch (and its error
    count) across targets: a polyglot repo must not download the catalog
    once per ecosystem. Omit it and every call fetches independently.

    Failures are counted so the CLI can exit non-zero (VS-12) and the
    failure is also recorded in the cache, where scan surfaces it as an
    INFO lookup-error -- never as "not exploited"/"zero probability".
    """
    state = {} if state is None else state
    cves = sorted({c for c in cve_ids if _is_cve_id(c)})
    summary = {"kev_errors": 0, "epss_refreshed": 0, "epss_not_found": 0, "epss_errors": 0}
    if not cves:
        return summary

    if "kev" not in state:
        state["kev"] = _fetch_kev()
    catalog, kev_status = state["kev"]

    if not state.get("kev_written"):
        if kev_status == "ok":
            kev_entry = _kev_entry_from_catalog(catalog)
        else:
            kev_entry = _kev_error_entry(cache_dir)
            summary["kev_errors"] = 1
        cache.put_enrichment_entries("KEV", [(cache.KEV_CATALOG_KEY, kev_entry)], cache_dir=cache_dir)
        state["kev_written"] = True

    epss_entries = []
    for cve in cves:
        item, status = _fetch_epss(cve)
        if status == "ok":
            parsed = _parse_epss_item(item)
            if parsed is None:
                status = "error"
            else:
                epss_entries.append((cve, {"status": "ok", **parsed}))
                summary["epss_refreshed"] += 1
        if status == "not_found":
            epss_entries.append((cve, {"status": "not_found"}))
            summary["epss_not_found"] += 1
        elif status == "error":
            epss_entries.append((cve, {"status": "error", "detail": "FIRST.org EPSS fetch failed"}))
            summary["epss_errors"] += 1
    cache.put_enrichment_entries("EPSS", epss_entries, cache_dir=cache_dir)

    return summary


def refresh_packages(packages: list[tuple[str, Optional[str]]], ecosystem: str = "PyPI",
                      cache_dir=cache.DEFAULT_CACHE_DIR,
                      enrichment_state: Optional[dict] = None) -> dict:
    """
    Fetch OSV + registry metadata for each (name, version) and write the
    results into the local cache. This is the only function in VSac that
    is allowed to originate from `vsac refresh` on the CLI.

    Returns a summary dict:
      {"refreshed": int, "osv_errors": int, "registry_errors": int, "unpinned": int,
       "kev_errors": int, "epss_refreshed": int, "epss_not_found": int, "epss_errors": int}

    "unpinned" is not a fetch error (nothing was attempted against OSV),
    but it is a coverage limitation the CLI reports and scan turns into a
    non-scored finding.

    KEV/EPSS enrichment is fetched only when OSV actually reported at
    least one CVE: with no CVEs there is nothing to enrich, and skipping
    the fetch keeps an ordinary refresh from depending on a third-party
    catalog being reachable. `enrichment_state`, when passed, is shared
    across calls so one refresh run fetches the KEV catalog once.
    """
    entries = []
    osv_errors = 0
    registry_errors = 0
    unpinned = 0
    cve_ids: set = set()

    for name, version in packages:
        vulns, osv_status = _fetch_osv(name, version, ecosystem=ecosystem)
        meta, registry_status = _fetch_registry(name, ecosystem)

        if osv_status == "error":
            osv_errors += 1
        elif osv_status == "unpinned":
            unpinned += 1
        if registry_status == "error":
            registry_errors += 1
        if isinstance(vulns, list):
            cve_ids.update(_cve_ids_from_vulns(vulns))

        entries.append((name, version, {
            "osv_vulns": vulns,
            "osv_status": osv_status,
            "registry_meta": meta,
            "registry_status": registry_status,
        }))

    cache.put_entries(entries, ecosystem=ecosystem, cache_dir=cache_dir)
    enrichment = refresh_enrichment(cve_ids, cache_dir=cache_dir, state=enrichment_state)

    return {
        "refreshed": len(entries),
        "osv_errors": osv_errors,
        "registry_errors": registry_errors,
        "unpinned": unpinned,
        **enrichment,
    }
