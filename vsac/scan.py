"""
vsac/scan.py — pure, cache-only evaluation. No network calls, ever.

This is the direct replacement for xbom's scan_one_package, with the
network calls surgically removed rather than patched around — per
DECISIONS.md, interleaving fetch + finding logic was the violation, so
the fix is a full separation, not a conditional skip. All network
fetching now lives exclusively in vsac.refresh; this module only reads
what refresh already wrote via vsac.cache.

Because there's no I/O left in the per-package evaluation, the
ThreadPoolExecutor from xbom's cmd_scan is gone too — it existed only to
parallelize network round-trips, which no longer happen here. The one
remaining I/O cost is loading the cache file, which scan_packages pays
exactly once per run and passes through to every package.

This file is orchestration only: CVE-extraction from cached OSV data,
the OUTDATED check, and cache-miss/lookup-error handling. Slopsquatting
and staleness/new-package heuristics live in vsac.slopsquat (they don't
touch the cache and don't need to live here) — this module just calls
into it and merges the results.

Finding types:
  - "CVE"            — from cached OSV data (carries EPSS metadata when
                        cached; EPSS never changes the CVSS severity)
  - "KEV"            — the CVE is in the cached CISA KEV catalog: a
                        separate actively-exploited fact, locked HIGH,
                        ordered before the base CVE finding
  - "enrichment_error" — KEV/EPSS data exists but is malformed/expired/
                        failed. Reported as an INFO lookup-error, NOT a
                        coverage gap: enrichment is optional, so this is
                        scored INFO rather than failing closed.
  - "supply chain"   — OUTDATED (here) / STALE (from vsac.slopsquat)
  - "slopsquatting"  — not-found / metadata-heuristic / sloppy-name
                        signals, from vsac.slopsquat plus the not-found
                        check below (not-found is the strongest: it
                        short-circuits every metadata heuristic)
  - "lookup_error"   — the cached refresh recorded an OSV or registry
                        fetch failure (i.e. it WAS attempted, but failed),
                        or the cached entry is malformed/expired, or the
                        dependency is unpinned so OSV could not be asked a
                        version-specific question. The latter two are
                        non_scored (fail closed); a refresh failure is a
                        scored MEDIUM per DECISIONS.md.
  - "coverage-gap"   — no cache entry exists at all for this package.
                        Not a severity-scale finding. Excluded from any
                        aggregate/rollup score. Forces a non-zero exit
                        independent of every other finding in the scan.
                        See DECISIONS.md — this is locked, not up for
                        re-litigation as "just treat it like an error".
"""

from __future__ import annotations

from typing import Optional

from . import cache, cvss, slopsquat


def _extract_cve_findings(vulns: list, kev_entries: Optional[dict] = None,
                          epss_entries: Optional[dict] = None,
                          kev_problem: Optional[str] = None,
                          epss_problem: Optional[str] = None) -> list[dict]:
    kev_findings: list[dict] = []
    cve_findings: list[dict] = []
    shape_findings: list[dict] = []
    seen_cve_ids = set()

    for v in vulns:
        if not isinstance(v, dict):
            shape_findings.append({
                "type": "lookup_error",
                "detail": "cached OSV entry was an unexpected (non-dict) shape — skipped",
            })
            continue

        vuln_id = v.get("id")
        default_id = vuln_id if isinstance(vuln_id, str) else "?"
        aliases = v.get("aliases")
        if not isinstance(aliases, list):
            aliases = [default_id]
        aliases = [a for a in aliases if isinstance(a, str)]
        cve_id = next((a for a in aliases if a.startswith("CVE-")), default_id)

        # Dedupe by CVE ID: OSV can legitimately return the same CVE
        # more than once for a single query (e.g. matched via multiple
        # affected ranges, or aliased under more than one advisory id
        # that both resolve to the same CVE). Whatever the upstream
        # cause, the same CVE for the same package/version must never
        # produce two separate findings.
        if cve_id in seen_cve_ids:
            continue
        seen_cve_ids.add(cve_id)

        severity = cvss.severity_for_vuln(v)
        fixed_ver = "see advisory"

        for affected in v.get("affected", []):
            if not isinstance(affected, dict):
                continue
            for rng in affected.get("ranges", []):
                if not isinstance(rng, dict):
                    continue
                for event in rng.get("events", []):
                    if isinstance(event, dict) and "fixed" in event:
                        fixed_ver = event["fixed"]

        # Enrichment is looked up ONLY when the caller supplied cache
        # mappings (scan_one_package always does; a bare library call to
        # this helper stays pure). Unusable enrichment is remembered and
        # reported once per package scan below -- never silently read as
        # a miss.
        kev_record, kev_reason = (
            cache.lookup_kev(cve_id, entries=kev_entries)
            if kev_entries is not None else (None, None)
        )
        epss_entry, epss_reason = (
            cache.lookup_epss(cve_id, entries=epss_entries)
            if epss_entries is not None else (None, None)
        )
        if kev_reason and kev_problem is None:
            kev_problem = kev_reason
        if epss_reason and epss_problem is None:
            epss_problem = epss_reason

        # KEV first: an actively-exploited CVE outranks its CVSS bucket for
        # attention/ordering. It is a SEPARATE finding -- the CVE's own
        # CVSS-derived severity is never rewritten or multiplied by it.
        if kev_record is not None:
            added = kev_record.get("date_added")
            kev_findings.append({
                "type": "KEV",
                "id": cve_id,
                "severity": "high",
                "source": "CISA KEV",
                "detail": (
                    f"{cve_id} is in CISA's Known Exploited Vulnerabilities catalog"
                    + (f" (added {added})" if added else "")
                ),
            })

        cve_finding = {"type": "CVE", "id": cve_id, "severity": severity, "fixed": fixed_ver}
        if kev_record is not None:
            cve_finding["kev"] = True
        if epss_entry is not None:
            # EPSS rides alongside CVSS as its own probability signal --
            # never folded into the CVSS score or the severity bucket.
            cve_finding["epss"] = epss_entry["epss"]
            cve_finding["epss_percentile"] = epss_entry.get("percentile")
            cve_finding["epss_source"] = "FIRST.org EPSS"
            if epss_entry.get("score_date"):
                cve_finding["epss_date"] = epss_entry["score_date"]
        cve_findings.append(cve_finding)

    # An existing-but-unusable enrichment entry means "we don't know",
    # never "not in KEV"/"EPSS 0". INFO is deliberate: enrichment is
    # optional, so it must not fail the default gate like a coverage gap,
    # but it stays visible and can gate at --gate INFO.
    problems = []
    if kev_problem is not None:
        problems.append({
            "type": "enrichment_error",
            "id": "KEV",
            "source": "CISA KEV",
            "detail": f"KEV enrichment is unavailable: {kev_problem}",
        })
    if epss_problem is not None:
        problems.append({
            "type": "enrichment_error",
            "id": "EPSS",
            "source": "FIRST.org EPSS",
            "detail": f"EPSS enrichment is unavailable: {epss_problem}",
        })
    # KEV signals first (active exploitation outranks a CVSS bucket for
    # ordering), then the base CVE findings carrying EPSS metadata, then
    # shape problems. Enrichment problems are per package scan -- at most
    # one per source here -- not one global finding per refresh run.
    return kev_findings + cve_findings + shape_findings + problems


def scan_one_package(name: str, version: Optional[str], ecosystem: str = "PyPI",
                      cache_dir=cache.DEFAULT_CACHE_DIR,
                      entries: Optional[dict] = None,
                      kev_entries: Optional[dict] = None,
                      epss_entries: Optional[dict] = None,
                      kev_problem: Optional[str] = None,
                      epss_problem: Optional[str] = None) -> dict:
    """
    Pure, cache-only evaluation of a single package. No network I/O.

    Returns {"name", "version", "findings": [...]}. If the package has
    never been refreshed, findings is exactly one coverage-gap finding —
    no CVE/supply-chain/slopsquatting evaluation is attempted, since
    there's nothing cached to evaluate against.

    `entries` is the already-loaded ecosystem cache from scan_packages;
    when omitted the file is read once for this lookup (library use).
    `kev_entries`/`epss_entries` are the already-loaded enrichment caches;
    when omitted they are read lazily, and only if there are CVEs to
    enrich (an empty cache is "no extra signal", never a coverage gap).
    """
    entry, cache_error = cache.lookup(name, version, ecosystem=ecosystem,
                                      cache_dir=cache_dir, entries=entries)

    if entry is None and cache_error is None:
        return {
            "name": name,
            "version": version,
            "findings": [{
                "type": "coverage-gap",
                "detail": (
                    f"no cache entry for {name}=={version or 'unpinned'} — "
                    f"run 'vsac refresh' before scanning"
                ),
            }],
        }

    if cache_error is not None:
        # Present-but-unusable cache data (malformed entry, old cache
        # format, or past MAX_ENTRY_AGE_DAYS). Fail closed: it must never
        # evaluate as "no vulnerabilities".
        return {
            "name": name,
            "version": version,
            "findings": [{
                "type": "lookup_error",
                "detail": f"cached data for {name}=={version or 'unpinned'} is unusable: {cache_error}",
                "cache_invalid": True,
            }],
        }

    findings: list[dict] = []

    osv_status = entry.get("osv_status")
    if osv_status == "error":
        findings.append({
            "type": "lookup_error",
            "detail": "cached refresh recorded an OSV fetch failure for this package",
        })
    elif osv_status == "unpinned":
        findings.append({
            "type": "lookup_error",
            "detail": (
                "dependency is unpinned (no exact version), so OSV could not be "
                "asked a version-specific question -- pin it with == to get a real "
                "vulnerability assessment"
            ),
            "unpinned": True,
        })
    else:
        vulns = entry.get("osv_vulns") or []
        if vulns and kev_entries is None:
            kev_entries, load_problem = cache.load_enrichment_cache("KEV", cache_dir)
            kev_problem = kev_problem or load_problem
        if vulns and epss_entries is None:
            epss_entries, load_problem = cache.load_enrichment_cache("EPSS", cache_dir)
            epss_problem = epss_problem or load_problem
        findings.extend(_extract_cve_findings(vulns, kev_entries=kev_entries,
                                              epss_entries=epss_entries,
                                              kev_problem=kev_problem,
                                              epss_problem=epss_problem))

    meta = entry.get("registry_meta")
    registry_status = entry.get("registry_status")

    if registry_status == "not_found":
        # Strongest slopsquatting signal: the name does not exist at all.
        # It short-circuits the metadata heuristics below -- there is no
        # registry metadata to evaluate when the package was never found.
        label = {"npm": "npm registry", "rust": "crates.io"}.get(ecosystem, "PyPI")
        findings.append({
            "type": "slopsquatting",
            "detail": f"NOT FOUND on {label} — possible hallucinated package name",
            "signals": [{
                "name": "registry_status",
                "state": "positive",
                "observation": f"package does not exist on {label}",
            }],
        })
    elif registry_status == "error":
        findings.append({
            "type": "lookup_error",
            "detail": "cached refresh recorded a registry fetch failure for this package",
        })
    elif registry_status == "ok":
        if ecosystem == "PyPI" and meta and version:
            info = meta.get("info")
            latest = info.get("version", "") if isinstance(info, dict) else ""
            if latest and latest != version:
                findings.append({
                    "type": "supply chain", "id": "OUTDATED",
                    "detail": f"pinned {version} — latest as of last refresh was {latest}",
                })

        findings.extend(slopsquat.evaluate(name, meta, ecosystem=ecosystem))

    return {"name": name, "version": version, "findings": findings}


def scan_packages(packages: list[tuple[str, Optional[str]]], ecosystem: str = "PyPI",
                   cache_dir=cache.DEFAULT_CACHE_DIR) -> list[dict]:
    """
    Pure sequential loop over one ecosystem. The package cache and both
    enrichment caches are loaded ONCE for the whole run (not re-read per
    package) and passed through.
    """
    entries = cache.load_ecosystem_cache(ecosystem, cache_dir)
    kev_entries, kev_problem = cache.load_enrichment_cache("KEV", cache_dir)
    epss_entries, epss_problem = cache.load_enrichment_cache("EPSS", cache_dir)
    return [scan_one_package(name, version, ecosystem=ecosystem,
                             cache_dir=cache_dir, entries=entries,
                             kev_entries=kev_entries, epss_entries=epss_entries,
                             kev_problem=kev_problem, epss_problem=epss_problem)
            for name, version in packages]


def has_coverage_gap(results: list[dict]) -> bool:
    return any(f["type"] == "coverage-gap" for r in results for f in r["findings"])
