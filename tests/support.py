"""Small shared helpers for the VSac test suite (no pytest fixtures needed)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from vsac import cache


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_entry(name: str = "requests", version: Optional[str] = "2.31.0", **overrides) -> dict:
    """A valid cache entry; override fields to model failures/malformed data."""
    entry = {
        "name": name,
        "version": version,
        "fetched_at": now_iso(),
        "osv_vulns": [],
        "osv_status": "ok",
        "registry_meta": None,
        "registry_status": "ok",
    }
    entry.update(overrides)
    return entry


def write_cache(cache_dir: Path, ecosystem: str, entries: dict) -> Path:
    """Write entries as a current-format ecosystem cache and return the file path."""
    cache.save_ecosystem_cache(ecosystem, entries, cache_dir)
    return cache._cache_file(ecosystem, cache_dir)


def write_raw_cache(cache_dir: Path, ecosystem: str, document) -> Path:
    """Write an arbitrary (possibly legacy/malformed) cache document verbatim."""
    path = cache._cache_file(ecosystem, cache_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def old_timestamp(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def vuln(cve: str = "CVE-2024-0001", vector: str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") -> dict:
    return {
        "id": cve,
        "aliases": [cve],
        "severity": [{"type": "CVSS_V3", "score": vector}],
    }
