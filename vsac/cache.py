"""
vsac/cache.py — local, on-disk dependency-metadata cache.

This module makes NO network calls, ever. It is the sole boundary between
`vsac refresh` (the only writer) and `vsac scan` (a reader only). Per
DECISIONS.md, `vsac scan` must never touch the network, not even
indirectly — so this module's job is to make "is this package cached"
and "what does the cache say about it" answerable with zero I/O beyond
the local filesystem.

Cache layout: one JSON file per ecosystem under the cache root. The file
is a versioned document (CACHE_FORMAT_VERSION) so an entry written by an
older/newer VSac is never silently interpreted with the wrong shape:

    {
      "format_version": 2,
      "entries": {
        "name@version": { ... entry ... },
        ...
      }
    }

    <cache_root>/PyPI.json
    <cache_root>/npm.json
    <cache_root>/rust.json

Entries are keyed by the ecosystem-canonical package name (PEP 503 for
PyPI: lowercase, runs of -_. collapsed to -; lowercase elsewhere), so
"typing_extensions" and "typing-extensions" are one cache entry, not two
and not a false coverage gap.

Each entry:
    {
      "name": str,
      "version": str | null,
      "fetched_at": ISO8601 str,
      "osv_vulns": [ ... raw OSV vuln dicts ... ],
      "osv_status": "ok" | "error" | "unpinned",
      "registry_meta": { ... raw registry response, or null ... },
      "registry_status": "ok" | "not_found" | "error",
    }

A missing entry is NOT the same as an entry with empty/failed status —
absence means "never refreshed," which is the trigger for a
coverage-gap finding in scan.py. An entry that IS present but whose
registry_status/osv_status is "error" reflects a refresh-time failure;
scan.py treats that as data (a lookup_error finding), not as absence.

An entry that is present but malformed, written by an incompatible cache
format, or older than MAX_ENTRY_AGE_DAYS is also not "clean": lookup()
returns a reason string and scan.py turns that into a non-scored
lookup-error finding (fail closed). Silently treating it as an empty,
vulnerability-free entry is exactly the bug this validation exists to
prevent.

Writes are crash-safe and concurrency-safe: callers hold an fcntl lock on
a sibling .lock file for the whole read-modify-write, and the JSON file is
replaced atomically via temp-file-and-rename. Concurrent `vsac refresh`
runs therefore merge instead of clobbering each other, and a crash mid-write
can never truncate the cache.

Enrichment caches (KEV.json, EPSS.json) are separate documents under the
same root, sharing the versioned wrapper, freshness limit, and locked/
atomic writes. They are keyed by CVE, not by package, so they never
participate in the package-cache coverage-gap logic: a missing enrichment
entry is "no extra signal", while a malformed/expired/failed entry -- or an
unreadable/corrupt enrichment file -- is an explicit reason string that
scan reports as an INFO lookup-error rather than reading it as "not
exploited" or a zero EPSS score.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

try:  # POSIX advisory locking; the suite targets Linux/macOS first.
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None

DEFAULT_CACHE_DIR = Path.home() / ".vsac" / "cache"

# Bump when the on-disk entry shape changes. Readers accept this version
# and the legacy (unversioned, flat) format; anything newer is refused
# rather than misread.
CACHE_FORMAT_VERSION = 2

# A cache entry is a snapshot of registry/OSV data; after this long it is
# no longer trustworthy as "as of now" and must be refreshed. Expired
# entries are a non-scored lookup error, never silently clean.
MAX_ENTRY_AGE_DAYS = 30

_ECOSYSTEM_FILENAMES = {
    "PyPI": "PyPI.json",
    "npm": "npm.json",
    "rust": "rust.json",
}

_VALID_OSV_STATUS = {"ok", "error", "unpinned"}
_VALID_REGISTRY_STATUS = {"ok", "not_found", "error"}
_REQUIRED_ENTRY_FIELDS = ("fetched_at", "osv_status", "registry_status")

# Enrichment caches (KEV / EPSS) are separate documents beside the
# per-ecosystem package caches: they describe CVEs, not packages, so they
# cannot live in PyPI.json/npm.json/rust.json without polluting the
# package-keyed namespace. They reuse the same versioned document wrapper,
# freshness limit, and atomic/locked writes.
_ENRICHMENT_FILENAMES = {"KEV": "KEV.json", "EPSS": "EPSS.json"}
_VALID_KEV_STATUS = {"ok", "error"}
# "not_found" is a real answer from EPSS (no score for this CVE), not a
# failure: it is cached so a later scan does not pretend it was never asked,
# but it produces no signal.
_VALID_EPSS_STATUS = {"ok", "not_found", "error"}
# The KEV catalog is one fetch, so it is cached as one entry rather than
# thousands of per-CVE entries -- either the whole catalog is fresh or it
# is not. EPSS is per-CVE and is keyed by CVE id.
KEV_CATALOG_KEY = "catalog"


def _cache_file(ecosystem: str, cache_dir: Path = DEFAULT_CACHE_DIR) -> Path:
    filename = _ECOSYSTEM_FILENAMES.get(ecosystem, f"{ecosystem}.json")
    return Path(cache_dir) / filename


def _enrichment_file(kind: str, cache_dir: Path = DEFAULT_CACHE_DIR) -> Path:
    if kind not in _ENRICHMENT_FILENAMES:
        raise ValueError(f"Unknown enrichment cache: {kind}")
    return Path(cache_dir) / _ENRICHMENT_FILENAMES[kind]


def normalize_name(name: str, ecosystem: str = "PyPI") -> str:
    """
    Canonical package name for cache keys. PyPI follows PEP 503
    (lowercase, runs of -_. collapsed to -); npm and crates.io names are
    lowercase by registry rule (crates.io additionally treats - and _ as
    equivalent, so collapse them the same way).
    """
    lowered = name.lower()
    if ecosystem in ("PyPI", "rust"):
        return re.sub(r"[-_.]+", "-", lowered)
    return lowered


def _cache_key(name: str, version: Optional[str], ecosystem: str = "PyPI") -> str:
    return f"{normalize_name(name, ecosystem)}@{version if version else 'None'}"


# Canonical CVE id shape, shared by KEV cache validation and the EPSS URL
# builder (refresh.py). ASCII digits only, and \Z (not $) so a trailing
# newline can never sneak through.
CVE_ID_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}\Z")


def is_cve_id(value: object) -> bool:
    return isinstance(value, str) and CVE_ID_RE.match(value) is not None


def _read_document(path: Path) -> tuple[dict, Optional[str]]:
    """
    Read one cache document.

    Returns (entries, problem): problem is None when the file is absent
    (nothing cached yet) or perfectly readable, otherwise a human-readable
    reason. Callers that treat "unusable" differently from "absent" (the
    enrichment caches) must use the reason; the package cache keeps its
    fail-closed coverage-gap behavior via _load_path().
    """
    if not path.exists():
        return {}, None
    try:
        raw = path.read_text(encoding="utf-8-sig")
        doc = json.loads(raw)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return {}, f"cache file {path.name} is unreadable or corrupt ({exc.__class__.__name__})"

    if not isinstance(doc, dict):
        return {}, f"cache file {path.name} is not a JSON object"
    if "format_version" in doc:
        try:
            version = int(doc["format_version"])
        except (TypeError, ValueError):
            return {}, f"cache file {path.name} has an invalid format_version"
        if version > CACHE_FORMAT_VERSION:
            # Written by a newer VSac: refuse rather than guess at the shape.
            return {}, (f"cache file {path.name} was written by a newer VSac "
                        f"(format_version {version} > {CACHE_FORMAT_VERSION})")
        entries = doc.get("entries")
        if not isinstance(entries, dict):
            return {}, f"cache file {path.name} has no entries object"
        return entries, None
    # Legacy v1: the file was the flat entries mapping itself.
    return doc, None


def _load_path(path: Path) -> dict:
    """Read one cache document and return its entries mapping (raw, unvalidated)."""
    # A corrupt cache file is treated identically to a missing one by the
    # package cache: every lookup against it becomes a coverage-gap,
    # fail-closed, never a crash and never a silent "assume empty is fine."
    return _read_document(path)[0]


def load_ecosystem_cache(ecosystem: str, cache_dir: Path = DEFAULT_CACHE_DIR) -> dict:
    """
    Return the raw entries mapping for one ecosystem. {} if absent,
    corrupt, or written by an incompatible cache format.

    This deliberately does NOT validate individual entries: callers that
    need "is this entry usable" use lookup()/get_entry(), which validate
    shape and age. Loading the file is the expensive part (one JSON parse
    per ecosystem per run), so scan and SBOM load once and pass the
    mapping through instead of re-reading per package.
    """
    return _load_path(_cache_file(ecosystem, cache_dir))


def _validate_osv_vulns(vulns: object) -> Optional[str]:
    """
    Deep-check the OSV payload shape scan.py consumes. A list is not
    enough: `aliases: 5` makes scan's CVE-id extraction raise TypeError,
    and a non-dict vuln entry would be skipped as a finding rather than
    reported as unusable data. Returns a reason string or None.
    """
    if not isinstance(vulns, list):
        return "osv_vulns is not a list"
    for index, vuln in enumerate(vulns):
        if not isinstance(vuln, dict):
            return f"osv_vulns[{index}] is not an object"
        vuln_id = vuln.get("id")
        if vuln_id is not None and not isinstance(vuln_id, str):
            return f"osv_vulns[{index}].id is not a string"
        aliases = vuln.get("aliases")
        if aliases is not None and (
            not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases)
        ):
            return f"osv_vulns[{index}].aliases is not a list of strings"
        severity = vuln.get("severity")
        if severity is not None and not isinstance(severity, list):
            return f"osv_vulns[{index}].severity is not a list"
        affected = vuln.get("affected")
        if affected is not None and not isinstance(affected, list):
            return f"osv_vulns[{index}].affected is not a list"
    return None


def _npm_license_value_ok(value: object) -> bool:
    """
    npm license fields are historically heterogeneous: a string, an object
    ({"type": "MIT", "url": ...} in old packages), or a list of either (the
    legacy `licenses` array). All of those are usable; anything else is not.
    """
    if value is None or isinstance(value, str):
        return True
    if isinstance(value, dict):
        return value.get("type") is None or isinstance(value.get("type"), str)
    if isinstance(value, list):
        return all(
            isinstance(item, str)
            or (isinstance(item, dict)
                and (item.get("type") is None or isinstance(item.get("type"), str)))
            for item in value
        )
    return False


def _validate_registry_meta(meta: object, ecosystem: str) -> Optional[str]:
    """
    Deep-check the registry metadata fields VSac actually reads
    (slopsquat dates, SBOM licenses, OUTDATED latest-version, license
    compliance). A dict whose inner fields are the wrong type is just as
    broken as a non-dict -- and must fail closed, not raise
    AttributeError later.
    """
    if meta is None:
        return None
    if not isinstance(meta, dict):
        return "registry_meta is not an object"

    if ecosystem == "PyPI":
        info = meta.get("info")
        if info is not None:
            if not isinstance(info, dict):
                return "registry_meta.info is not an object"
            classifiers = info.get("classifiers")
            if classifiers is not None and (
                not isinstance(classifiers, list)
                or not all(isinstance(c, str) for c in classifiers)
            ):
                return "registry_meta.info.classifiers is not a list of strings"
            # License compliance reads these; null is "not provided",
            # anything else non-string is unusable data.
            for field in ("license", "license_expression"):
                value = info.get(field)
                if value is not None and not isinstance(value, str):
                    return f"registry_meta.info.{field} is not a string"
            # Fields the slopsquatting signals read (name identity,
            # author/maintainer count). Registry JSON uses null for
            # "not provided"; anything else non-string is unusable.
            for field in ("name", "author", "maintainer", "author_email", "maintainer_email"):
                if field in info and info[field] is not None and not isinstance(info[field], str):
                    return f"registry_meta.info.{field} is not a string"
        releases = meta.get("releases")
        if releases is not None:
            if not isinstance(releases, dict):
                return "registry_meta.releases is not an object"
            for release_version, files in releases.items():
                if not isinstance(files, list) or any(not isinstance(f, dict) for f in files):
                    return f"registry_meta.releases[{release_version!r}] is not a list of objects"
    elif ecosystem == "npm":
        name_field = meta.get("name")
        if name_field is not None and not isinstance(name_field, str):
            return "registry_meta.name is not a string"
        for field in ("license", "licenses"):
            if not _npm_license_value_ok(meta.get(field)):
                return f"registry_meta.{field} is not a string, object, or list of those"
        versions = meta.get("versions")
        if versions is not None and (
            not isinstance(versions, dict)
            or any(not isinstance(v, dict) for v in versions.values())
        ):
            return "registry_meta.versions is not an object of objects"
        if isinstance(versions, dict):
            # Per-version fields the slopsquatting signals read. npm sends
            # `_npmUser` as an object, and `dist.attestations` as an object
            # when provenance exists; anything else is unusable data.
            for version, manifest in versions.items():
                for field in ("license", "licenses"):
                    if not _npm_license_value_ok(manifest.get(field)):
                        return (f"registry_meta.versions[{version!r}].{field} "
                                f"is not a string, object, or list of those")
                npm_user = manifest.get("_npmUser")
                if npm_user is not None and not isinstance(npm_user, (dict, str)):
                    return f"registry_meta.versions[{version!r}]._npmUser is not an object or string"
                dist = manifest.get("dist")
                if dist is not None:
                    if not isinstance(dist, dict):
                        return f"registry_meta.versions[{version!r}].dist is not an object"
                    attestations = dist.get("attestations")
                    if attestations is not None and not isinstance(attestations, dict):
                        return (f"registry_meta.versions[{version!r}].dist.attestations "
                                f"is not an object")
        time_map = meta.get("time")
        if time_map is not None:
            if not isinstance(time_map, dict):
                return "registry_meta.time is not an object"
            if any(not isinstance(v, str) for v in time_map.values()):
                return "registry_meta.time has a non-string timestamp"
        author = meta.get("author")
        if author is not None and not isinstance(author, (str, dict)):
            return "registry_meta.author is not a string or object"
        maintainers = meta.get("maintainers")
        if maintainers is not None and (
            not isinstance(maintainers, list)
            or any(not isinstance(m, (dict, str)) for m in maintainers)
        ):
            return "registry_meta.maintainers is not a list of objects or strings"
        downloads = meta.get("downloads")
        if downloads is not None:
            if isinstance(downloads, bool):
                return "registry_meta.downloads is not a number or object"
            if isinstance(downloads, int):
                if downloads < 0:
                    return "registry_meta.downloads is negative"
            elif isinstance(downloads, dict):
                for field in ("last_month", "monthly", "weekly", "total"):
                    if field in downloads:
                        value = downloads[field]
                        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                            return (f"registry_meta.downloads.{field} is not a "
                                    f"non-negative integer")
            else:
                return "registry_meta.downloads is not a number or object"
        dist_tags = meta.get("dist-tags")
        if dist_tags is not None:
            if not isinstance(dist_tags, dict):
                return "registry_meta.dist-tags is not an object"
            if "latest" in dist_tags and not isinstance(dist_tags["latest"], str):
                return "registry_meta.dist-tags.latest is not a string"
    elif ecosystem == "rust":
        versions = meta.get("versions")
        if versions is not None and (
            not isinstance(versions, list) or any(not isinstance(v, dict) for v in versions)
        ):
            return "registry_meta.versions is not a list of objects"
        if isinstance(versions, list):
            for index, version in enumerate(versions):
                created_at = version.get("created_at")
                if created_at is not None and not isinstance(created_at, str):
                    return f"registry_meta.versions[{index}].created_at is not a string"
                for field in ("license", "license_file"):
                    value = version.get(field)
                    if value is not None and not isinstance(value, str):
                        return f"registry_meta.versions[{index}].{field} is not a string"
        crate = meta.get("crate")
        if crate is not None:
            if not isinstance(crate, dict):
                return "registry_meta.crate is not an object"
            crate_name = crate.get("name")
            if crate_name is not None and not isinstance(crate_name, str):
                return "registry_meta.crate.name is not a string"
            for field in ("downloads", "recent_downloads"):
                if field in crate:
                    value = crate[field]
                    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                        return f"registry_meta.crate.{field} is not a non-negative integer"
    return None


def _validate_entry(entry: object, key: str, ecosystem: str) -> tuple[Optional[dict], Optional[str]]:
    """Return (entry, None) if usable, else (None, human-readable reason)."""
    if not isinstance(entry, dict):
        return None, f"cache entry {key} is not a JSON object"

    missing = [field for field in _REQUIRED_ENTRY_FIELDS if field not in entry]
    if missing:
        return None, f"cache entry {key} is malformed (missing {', '.join(missing)})"

    if entry.get("osv_status") not in _VALID_OSV_STATUS:
        return None, f"cache entry {key} has an unknown osv_status {entry.get('osv_status')!r}"
    if entry.get("registry_status") not in _VALID_REGISTRY_STATUS:
        return None, f"cache entry {key} has an unknown registry_status {entry.get('registry_status')!r}"

    # Legacy fail-open: older VSac wrote osv_status "ok" for an unpinned
    # dependency even though OSV was never asked a version-specific
    # question. Accepting that would re-open VS-01 through old caches.
    if entry.get("osv_status") == "ok" and entry.get("version") is None:
        return None, (
            f"cache entry {key} records osv_status 'ok' for an unpinned dependency -- "
            f"OSV cannot have assessed it; run 'vsac refresh' to re-record it honestly"
        )
    if entry.get("osv_status") == "unpinned" and entry.get("version") is not None:
        return None, f"cache entry {key} records osv_status 'unpinned' for a pinned dependency"

    problem = _validate_osv_vulns(entry.get("osv_vulns", []))
    if problem:
        return None, f"cache entry {key} has unusable OSV data: {problem}"
    problem = _validate_registry_meta(entry.get("registry_meta"), ecosystem)
    if problem:
        return None, f"cache entry {key} has unusable registry metadata: {problem}"

    # A mis-keyed entry would attribute one package's vulns to another.
    key_name, _, key_version = key.rpartition("@")
    if "name" in entry and normalize_name(str(entry["name"]), ecosystem) != normalize_name(key_name, ecosystem):
        return None, (f"cache entry {key} claims to be for {entry['name']!r} -- "
                      f"refusing mismatched identity")
    cached_version = entry.get("version")
    if str(cached_version if cached_version is not None else "None") != key_version:
        return None, (f"cache entry {key} claims version {cached_version!r} -- "
                      f"refusing mismatched identity")

    reason = _freshness_error(entry, key)
    if reason:
        return None, reason

    return entry, None


def _freshness_error(entry: dict, key: str) -> Optional[str]:
    """
    Shared fetched_at/max-age validation for package and enrichment cache
    entries. An entry is a snapshot, not a permanent fact: expired or
    future-dated data must never be read as current.
    """
    fetched_at = entry.get("fetched_at")
    try:
        fetched = datetime.fromisoformat(str(fetched_at).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return f"cache entry {key} has an unparseable fetched_at {fetched_at!r}"
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)

    age = datetime.now(timezone.utc) - fetched
    if age < -timedelta(days=1):
        return f"cache entry {key} was fetched in the future ({fetched_at})"
    if age > timedelta(days=MAX_ENTRY_AGE_DAYS):
        return (
            f"cache entry {key} is {age.days} days old "
            f"(max {MAX_ENTRY_AGE_DAYS}) -- run 'vsac refresh' again"
        )
    return None


def lookup(name: str, version: Optional[str], ecosystem: str = "PyPI",
           cache_dir: Path = DEFAULT_CACHE_DIR,
           entries: Optional[dict] = None) -> tuple[Optional[dict], Optional[str]]:
    """
    Look up one package.

    Returns:
      (None, None)          -- no entry at all (the coverage-gap signal)
      (entry, None)         -- a usable entry
      (None, reason)        -- an entry exists but is malformed/expired/
                               incompatible; fail closed with a lookup error

    `entries` lets a caller that already loaded the ecosystem cache once
    (scan_packages, build_sbom) pass it through instead of re-reading the
    file per package.
    """
    data = load_ecosystem_cache(ecosystem, cache_dir) if entries is None else entries
    key = _cache_key(name, version, ecosystem)
    if key not in data:
        return None, None
    return _validate_entry(data[key], key, ecosystem)


def get_entry(name: str, version: Optional[str], ecosystem: str = "PyPI",
              cache_dir: Path = DEFAULT_CACHE_DIR,
              entries: Optional[dict] = None) -> Optional[dict]:
    """
    Return the usable cache entry for (name, version), or None if it has
    never been refreshed OR is malformed/expired. Callers that must
    distinguish those two cases (scan.py) use lookup() instead; this
    convenience form is for consumers like SBOM enrichment where an
    unusable entry simply means "no enrichment".
    """
    entry, _reason = lookup(name, version, ecosystem=ecosystem,
                            cache_dir=cache_dir, entries=entries)
    return entry


# --------------------------------------------------------------- enrichment
#
# KEV/EPSS are optional enrichment for CVEs discovered in the package cache.
# They are deliberately NOT package entries: a CVE can appear under many
# packages, and a missing enrichment entry means "no extra signal", not
# "this package was never assessed" -- so these lookups never produce a
# coverage-gap. Unusable (malformed/expired/failed) enrichment data is still
# reported by scan.py as an INFO lookup-error rather than silently ignored.


def load_enrichment_cache(kind: str, cache_dir: Path = DEFAULT_CACHE_DIR) -> tuple[dict, Optional[str]]:
    """
    Return (entries, problem) for one enrichment source. problem is None
    when the file is absent or readable; a corrupt file, a newer format, or
    a missing entries object yields a reason instead of silently looking
    like "no enrichment data" (which would read as "not in KEV").
    """
    return _read_document(_enrichment_file(kind, cache_dir))


def _validate_kev_catalog(entry: object, key: str) -> tuple[Optional[dict], Optional[str]]:
    """Return (catalog, None) if usable, else (None, human-readable reason)."""
    if not isinstance(entry, dict):
        return None, f"KEV cache entry {key} is not a JSON object"

    reason = _freshness_error(entry, key)
    if reason:
        return None, reason

    status = entry.get("status")
    if status not in _VALID_KEV_STATUS:
        return None, f"KEV cache entry {key} has an unknown status {status!r}"
    if status != "ok":
        detail = entry.get("detail") or "fetch failed"
        return None, f"KEV catalog refresh failed: {detail}"

    cves = entry.get("cves")
    if not isinstance(cves, dict):
        return None, f"KEV cache entry {key} has no usable CVE mapping"
    for cve, record in cves.items():
        if not is_cve_id(cve):
            return None, f"KEV cache entry {key} has an invalid CVE id {cve!r}"
        if not isinstance(record, dict):
            return None, f"KEV cache entry {key} has a non-object record for {cve}"

    last_error = entry.get("last_error")
    if last_error is not None and not isinstance(last_error, dict):
        return None, f"KEV cache entry {key} has a malformed last_error"
    return entry, None


def _validate_epss_entry(entry: object, key: str) -> tuple[Optional[dict], Optional[str]]:
    """Return (entry, None) if usable, else (None, human-readable reason)."""
    if not isinstance(entry, dict):
        return None, f"EPSS cache entry {key} is not a JSON object"

    reason = _freshness_error(entry, key)
    if reason:
        return None, reason

    status = entry.get("status")
    if status not in _VALID_EPSS_STATUS:
        return None, f"EPSS cache entry {key} has an unknown status {status!r}"
    if status == "not_found":
        return entry, None
    if status != "ok":
        detail = entry.get("detail") or "fetch failed"
        return None, f"EPSS refresh failed for {key}: {detail}"

    score = entry.get("epss")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0.0 <= score <= 1.0:
        return None, f"EPSS cache entry {key} has an invalid epss score {score!r}"
    percentile = entry.get("percentile")
    if percentile is not None and (
        isinstance(percentile, bool)
        or not isinstance(percentile, (int, float))
        or not 0.0 <= percentile <= 1.0
    ):
        return None, f"EPSS cache entry {key} has an invalid percentile {percentile!r}"
    return entry, None


def lookup_kev(cve: str, cache_dir: Path = DEFAULT_CACHE_DIR,
               entries: Optional[dict] = None) -> tuple[Optional[dict], Optional[str]]:
    """
    Look up one CVE in the cached CISA KEV catalog.

    Returns:
      (record, None)  -- the CVE is in KEV (a real hit)
      (None, None)    -- no KEV cache, or a usable catalog that does not
                         list this CVE (a real miss)
      (record|None, reason) -- catalog data exists but is malformed/expired/
                         failed (or its last refresh failed while a still-fresh
                         catalog was preserved). Membership from the preserved
                         catalog is still returned, but the reason must be
                         reported: never read unusable data as a miss.
    """
    if entries is None:
        data, problem = load_enrichment_cache("KEV", cache_dir)
        if problem:
            return None, problem
    else:
        data = entries
    if KEV_CATALOG_KEY not in data:
        return None, None
    catalog, reason = _validate_kev_catalog(data[KEV_CATALOG_KEY], KEV_CATALOG_KEY)
    if reason:
        return None, reason

    warning = None
    last_error = catalog.get("last_error")
    if isinstance(last_error, dict):
        detail = last_error.get("detail") or "fetch failed"
        at = last_error.get("at")
        warning = f"last KEV refresh failed: {detail}" + (f" ({at})" if at else "")

    record = catalog["cves"].get(cve)
    return (record, warning) if record is not None else (None, warning)


def get_kev_catalog(cache_dir: Path = DEFAULT_CACHE_DIR) -> tuple[Optional[dict], Optional[str]]:
    """
    Return the usable cached KEV catalog entry, (None, None) when nothing is
    cached, or (None, reason) when it exists but cannot be trusted.
    """
    data, problem = load_enrichment_cache("KEV", cache_dir)
    if problem:
        return None, problem
    if KEV_CATALOG_KEY not in data:
        return None, None
    return _validate_kev_catalog(data[KEV_CATALOG_KEY], KEV_CATALOG_KEY)


def lookup_epss(cve: str, cache_dir: Path = DEFAULT_CACHE_DIR,
                entries: Optional[dict] = None) -> tuple[Optional[dict], Optional[str]]:
    """
    Look up one CVE's cached EPSS score.

    Returns (entry, None) on a hit, (None, None) when no EPSS data exists
    (optional enrichment -- not a coverage gap), and (None, reason) when an
    entry exists but is malformed/expired/failed (never read as a zero score).
    """
    if entries is None:
        data, problem = load_enrichment_cache("EPSS", cache_dir)
        if problem:
            return None, problem
    else:
        data = entries
    if cve not in data:
        return None, None
    entry, reason = _validate_epss_entry(data[cve], cve)
    if reason:
        return None, reason
    if entry.get("status") == "not_found":
        return None, None
    return entry, None


def put_enrichment_entries(kind: str, entries: list[tuple[str, dict]],
                           cache_dir: Path = DEFAULT_CACHE_DIR) -> None:
    """
    Batch-write enrichment entries under the same lock + atomic rename as
    the package cache. Each entry gets a fetched_at stamp (unless it
    already carries one, which only tests/backfills do).
    """
    path = _enrichment_file(kind, cache_dir)
    now = datetime.now(timezone.utc).isoformat()
    with _exclusive_lock(path):
        data = _load_path(path)
        for key, entry in entries:
            entry = dict(entry)
            entry.setdefault("fetched_at", now)
            data[key] = entry
        _write_entries(path, data)


def _atomic_write(path: Path, text: str) -> None:
    """Write text to path via temp file + rename so a crash can never truncate it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f"{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


@contextmanager
def _exclusive_lock(path: Path) -> Iterator[None]:
    """
    Cross-process exclusive lock for the read-modify-write cycle.

    fcntl.flock is held on a sibling .lock file (never the data file
    itself, which gets replaced by rename). On platforms without fcntl the
    lock is a no-op but writes are still atomic; the worst case there is a
    lost update between concurrent refreshes, never a truncated file.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(f"{path.name}.lock")
    with open(lock_path, "a+", encoding="utf-8") as handle:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _write_entries(path: Path, entries: dict) -> None:
    document = {"format_version": CACHE_FORMAT_VERSION, "entries": entries}
    _atomic_write(path, json.dumps(document, indent=2, sort_keys=True))


def save_ecosystem_cache(ecosystem: str, data: dict, cache_dir: Path = DEFAULT_CACHE_DIR) -> None:
    """Replace one ecosystem's entries wholesale (locked + atomic)."""
    path = _cache_file(ecosystem, cache_dir)
    with _exclusive_lock(path):
        _write_entries(path, data)


def put_entry(name: str, version: Optional[str], entry: dict, ecosystem: str = "PyPI",
              cache_dir: Path = DEFAULT_CACHE_DIR) -> None:
    """Write/overwrite one entry. Called only from refresh.py."""
    put_entries([(name, version, entry)], ecosystem=ecosystem, cache_dir=cache_dir)


def put_entries(entries: list[tuple[str, Optional[str], dict]], ecosystem: str = "PyPI",
                 cache_dir: Path = DEFAULT_CACHE_DIR) -> None:
    """
    Batch write: one locked read-modify-write for a whole refresh run.

    The lock is held across load+merge+write, so a second refresh running
    concurrently merges its entries instead of overwriting ours with a
    stale snapshot; the rename makes the result all-or-nothing.
    """
    path = _cache_file(ecosystem, cache_dir)
    now = datetime.now(timezone.utc).isoformat()
    with _exclusive_lock(path):
        data = _load_path(path)
        for name, version, entry in entries:
            entry = dict(entry)
            entry.setdefault("name", name)
            entry.setdefault("version", version)
            entry["fetched_at"] = now
            data[_cache_key(name, version, ecosystem)] = entry
        _write_entries(path, data)
