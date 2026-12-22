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


def _cache_file(ecosystem: str, cache_dir: Path = DEFAULT_CACHE_DIR) -> Path:
    filename = _ECOSYSTEM_FILENAMES.get(ecosystem, f"{ecosystem}.json")
    return Path(cache_dir) / filename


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


def _load_path(path: Path) -> dict:
    """Read one cache document and return its entries mapping (raw, unvalidated)."""
    if not path.exists():
        return {}
    try:
        raw = path.read_text(encoding="utf-8-sig")
        doc = json.loads(raw)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        # A corrupt cache file is treated identically to a missing one:
        # every lookup against it becomes a coverage-gap, fail-closed,
        # never a crash and never a silent "assume empty is fine."
        return {}

    if not isinstance(doc, dict):
        return {}
    if "format_version" in doc:
        try:
            version = int(doc["format_version"])
        except (TypeError, ValueError):
            return {}
        if version > CACHE_FORMAT_VERSION:
            # Written by a newer VSac: refuse rather than guess at the shape.
            return {}
        entries = doc.get("entries")
        return entries if isinstance(entries, dict) else {}
    # Legacy v1: the file was the flat entries mapping itself.
    return doc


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


def _validate_registry_meta(meta: object, ecosystem: str) -> Optional[str]:
    """
    Deep-check the registry metadata fields VSac actually reads
    (slopsquat dates, SBOM licenses, OUTDATED latest-version). A dict
    whose inner fields are the wrong type is just as broken as a
    non-dict -- and must fail closed, not raise AttributeError later.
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
        releases = meta.get("releases")
        if releases is not None:
            if not isinstance(releases, dict):
                return "registry_meta.releases is not an object"
            for release_version, files in releases.items():
                if not isinstance(files, list) or any(not isinstance(f, dict) for f in files):
                    return f"registry_meta.releases[{release_version!r}] is not a list of objects"
    elif ecosystem == "npm":
        versions = meta.get("versions")
        if versions is not None and (
            not isinstance(versions, dict)
            or any(not isinstance(v, dict) for v in versions.values())
        ):
            return "registry_meta.versions is not an object of objects"
        time_map = meta.get("time")
        if time_map is not None and not isinstance(time_map, dict):
            return "registry_meta.time is not an object"
    elif ecosystem == "rust":
        versions = meta.get("versions")
        if versions is not None and (
            not isinstance(versions, list) or any(not isinstance(v, dict) for v in versions)
        ):
            return "registry_meta.versions is not a list of objects"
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

    fetched_at = entry.get("fetched_at")
    try:
        fetched = datetime.fromisoformat(str(fetched_at).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None, f"cache entry {key} has an unparseable fetched_at {fetched_at!r}"
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)

    age = datetime.now(timezone.utc) - fetched
    if age < -timedelta(days=1):
        return None, f"cache entry {key} was fetched in the future ({fetched_at})"
    if age > timedelta(days=MAX_ENTRY_AGE_DAYS):
        return None, (
            f"cache entry {key} is {age.days} days old "
            f"(max {MAX_ENTRY_AGE_DAYS}) -- run 'vsac refresh' again"
        )

    return entry, None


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
