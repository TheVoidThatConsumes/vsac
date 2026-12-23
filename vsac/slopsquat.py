"""
vsac/slopsquat.py — slopsquatting heuristics.

Originally a direct port of xbom's slopsquatting heuristic: name-pattern
matching plus registry-metadata age checks. VS-I3 adds metadata-based
signals on top, still local and off the network: this module never touches
the cache itself and never needs refresh timestamps beyond what's already
sitting in a registry_meta blob — the caller (scan.py) hands it whatever it
already has, and it hands back findings + named signal observations.

The ported parts stay diffable against xbom (SLOPPY_PATTERNS, its npm
variant, has_sloppy_name(), and the staleness / newly-registered-package
thresholds). Do not fold cache-eval logic into this file. If xbom's
heuristic changes upstream, that diff lands here, not in scan.py.

VS-I3 signal model: every metadata heuristic is its own named signal,
never one opaque score. A signal is one dict:

    {"name": "downloads", "state": "positive", "observation": "..."}

`state` is one of:
  - "positive"  the observation raises slopsquatting suspicion,
  - "negative"  the observation does not,
  - "unknown"   the metadata does not answer the question.

"unknown" is never reported as false: a registry that does not expose a
field (PyPI has no download counts or per-package trusted-publishing
field, for instance) must not read as "0 downloads" or "no provenance".
Signals never average into a score and never downgrade each other: any
positive signal is enough to emit the slopsquatting finding, and per the
locked category policy (DECISIONS.md §6) that finding is HIGH. A weak
signal alone is still a finding, not silence.

All metadata is attacker-controlled, so every reader type-checks nested
fields (the cache's own validation is extended to match) and every
observation is bounded by MAX_SIGNAL_OBSERVATION; a malformed blob yields
"unknown", never a crash and never a false negative.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Optional

from .cache import normalize_name

STALE_YEARS = 2
NEW_PACKAGE_DAYS = 90

SLOPPY_PATTERNS = [
    r"^python-[\w]+-[\w]+$",
    r"^[\w]+-helper-[\w]+$",
    r"^[\w]+-client-[\w]+$",
    r"^[\w]+-api-[\w]+$",
    r"^[\w]+-utils-[\w]+$",
    r"^[\w]+-tools-[\w]+$",
    r"^[\w]+-wrapper-[\w]+$",
]

SLOPPY_PATTERNS_NPM = [
    r"^node-[\w-]+-helper$",
    r"^[\w-]+-utils-[\w-]+$",
    r"^[\w-]+-client-wrapper$",
    r"^[\w-]+-api-tools$",
]


def has_sloppy_name(name: str, ecosystem: str = "PyPI") -> bool:
    if not isinstance(name, str):
        return False
    patterns = SLOPPY_PATTERNS_NPM if ecosystem == "npm" else SLOPPY_PATTERNS
    return any(re.match(p, name, re.IGNORECASE) for p in patterns)


# ---------------------------------------------------------------- signals
#
# Bounds. Each metadata field below can be attacker-controlled (a registry
# response is remote input), so every list is capped before it is walked,
# every observation is clipped, and the edit-distance search is capped by
# both the curated popular-name list size and MAX_EDIT_DISTANCE.

SIGNAL_POSITIVE = "positive"
SIGNAL_NEGATIVE = "negative"
SIGNAL_UNKNOWN = "unknown"

# Name-based signals: a positive one is strong on its own (a typo of, or a
# normalized collision with, a real popular name). Metadata signals are
# weaker individually -- one is MEDIUM, two or more independent ones HIGH.
NAME_SIGNALS = frozenset({"name_distance", "name_collision"})

MAX_SIGNAL_OBSERVATION = 240
MAX_DETAIL_LEN = 600
MAX_NAME_LEN = 120
MAX_DATE_LEN = 64
MAX_DATE_ENTRIES = 10000
MAX_VERSION_SCAN = 2000
MAX_MAINTAINER_ENTRIES = 1000
MAX_EDIT_DISTANCE = 2
# Below this length a one-edit neighbour of a popular name is almost always
# another real, unrelated package (pip ~ pop/pie/hip, log ~ dog), so short
# names only get the exact-match check.
MIN_FUZZY_NAME_LEN = 5
# Small clock skew between us and the registry must not turn into a
# fabricated "future release" observation.
FUTURE_SKEW_TOLERANCE = timedelta(minutes=5)

# A package with fewer than this many downloads is worth a look; a package
# with more is not suspicious on that axis alone.
LOW_DOWNLOADS = 100
# A publish burst: several releases compressed into a short window.
CADENCE_MIN_RELEASES = 5
CADENCE_BURST_DAYS = 14
# A burst only matters if it is recent: a 14-day flurry from years ago is
# normal release history, not a takeover. Anchored on scan time (the cache
# is at most MAX_ENTRY_AGE_DAYS old); a young package counts regardless.
RECENT_CADENCE_DAYS = 90
# A recent publisher takeover: the latest publisher appeared recently on a
# package that is itself old.
RECENT_PUBLISHER_DAYS = 90
TAKEOVER_MIN_PACKAGE_AGE_DAYS = 365

# Small, curated, per-ecosystem lists: deliberately bounded rather than
# "every package on the registry" (that would need a network and a
# different design). Exact matches are never flagged -- a popular package
# is not its own slopsquat.
POPULAR_PACKAGES = {
    "PyPI": ("requests", "urllib3", "numpy", "pandas", "flask",
             "django", "setuptools", "pip", "boto3", "cryptography"),
    "npm": ("react", "lodash", "express", "axios", "typescript",
            "next", "vue", "jquery", "moment", "chalk"),
    "rust": ("serde", "tokio", "rand", "regex", "clap",
             "log", "anyhow", "thiserror", "reqwest", "chrono"),
}


def _clip(text: object, limit: int = MAX_SIGNAL_OBSERVATION) -> str:
    """Collapse whitespace and bound length, so no observation is unbounded."""
    collapsed = " ".join(str(text).split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3].rstrip() + "..."


def _signal(name: str, state: str, observation: str) -> dict:
    return {"name": name, "state": state, "observation": _clip(observation)}


def _as_str(value: object) -> Optional[str]:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value or None


def _as_count(value: object) -> Optional[int]:
    # bool is an int subclass: True must never launder into download count 1.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _parse_date(date_str: object) -> Optional[datetime]:
    # Bound the input before handing it to fromisoformat: registry dates are
    # short ISO strings, and a multi-megabyte "date" is not worth parsing.
    if not isinstance(date_str, str) or not date_str or len(date_str) > MAX_DATE_LEN:
        return None
    try:
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        # DEVIATION FROM DIRECT PORT, flagged deliberately: xbom's
        # original main.py (line ~1145) reads PyPI's "upload_time"
        # field, which has no timezone suffix (e.g.
        # "2020-01-01T00:00:00", no trailing Z). fromisoformat()
        # then produces a naive datetime, the subtraction against
        # datetime.now(timezone.utc) raises TypeError, and xbom's
        # bare `except Exception` silently swallows it -- days_since()
        # returns None and the STALE check never fires, for every PyPI
        # package, always. Confirmed present in xbom's real source,
        # not introduced by this port.
        #
        # Left as a silent no-op, this violates the project's own
        # fail-closed principle (DECISIONS.md) more than it honors
        # "port with zero drift" -- a security signal that never
        # fires is worse than a small, flagged deviation. PyPI's
        # naive timestamps are UTC by convention, so we assume UTC
        # here rather than leave the comparison broken.
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def days_since(date_str: Optional[str]) -> Optional[int]:
    dt = _parse_date(date_str)
    if dt is None:
        return None
    return (datetime.now(timezone.utc) - dt).days


def _age_days(dt: datetime) -> int:
    return (datetime.now(timezone.utc) - dt).days


def registry_dates(meta: Optional[dict], ecosystem: str) -> list[str]:
    """
    Extract every known publish/release timestamp for a package from its
    cached registry metadata blob, ecosystem-specific shape and all.
    Bounded by MAX_DATE_ENTRIES: the blob is remote input, so a huge
    releases/versions map is truncated rather than materialized.
    """
    # A non-dict blob can come from a library caller (cache validation
    # rejects it on the normal path): never call .get() on it.
    if not isinstance(meta, dict):
        return []

    def _bounded(values):
        out = []
        for value in values:
            if len(out) >= MAX_DATE_ENTRIES:
                break
            out.append(value)
        return out

    if ecosystem == "npm":
        time_map = meta.get("time")
        if not isinstance(time_map, dict):
            return []
        return _bounded(v for k, v in time_map.items()
                        if k not in ("created", "modified") and isinstance(v, str))
    if ecosystem == "rust":
        versions = meta.get("versions")
        if not isinstance(versions, list):
            return []
        return _bounded(v.get("created_at") for v in versions
                        if isinstance(v, dict) and isinstance(v.get("created_at"), str))
    # PyPI
    releases = meta.get("releases")
    if not isinstance(releases, dict):
        return []
    dates = []
    for rel_files in releases.values():
        if len(dates) >= MAX_DATE_ENTRIES:
            break
        if not isinstance(rel_files, list):
            continue
        for f in rel_files:
            if len(dates) >= MAX_DATE_ENTRIES:
                break
            if isinstance(f, dict) and isinstance(f.get("upload_time"), str):
                dates.append(f["upload_time"])
    return dates


def _sorted_dates(dates: list) -> list[datetime]:
    """Parse, dedupe and sort timestamps; bounded by MAX_DATE_ENTRIES."""
    parsed = {dt for dt in (_parse_date(raw) for raw in dates[:MAX_DATE_ENTRIES]) if dt is not None}
    return sorted(parsed)


def _plural(value: int, unit: str) -> str:
    return f"{value} {unit}" + ("" if value == 1 else "s")


def _format_span(delta: timedelta) -> str:
    """Human-readable duration, coarse enough to never say '0 seconds'."""
    seconds = max(int(delta.total_seconds()), 1)
    if seconds >= 86400:
        return _plural(seconds // 86400, "day")
    if seconds >= 3600:
        return _plural(seconds // 3600, "hour")
    if seconds >= 60:
        return _plural(seconds // 60, "minute")
    return _plural(seconds, "second")


def _package_age_signal(dates: list[datetime]) -> dict:
    if not dates:
        return _signal("package_age", SIGNAL_UNKNOWN, "no release dates in registry metadata")
    first = dates[0]
    delta = datetime.now(timezone.utc) - first
    if delta < -FUTURE_SKEW_TOLERANCE:
        # Registry timestamps are server-side; a clearly future one is
        # skewed or fabricated metadata, not a normal old/new package.
        return _signal("package_age", SIGNAL_POSITIVE,
                       f"first release {first.date().isoformat()} is dated "
                       f"{_format_span(-delta)} in the future")
    # Sub-tolerance skew (or a release a moment ago) reads as age zero,
    # never as a negative age or a bogus "future" claim.
    age = max(delta.days, 0)
    age_label = "just now" if age == 0 else f"{age} days ago"
    if age < NEW_PACKAGE_DAYS:
        return _signal("package_age", SIGNAL_POSITIVE,
                       f"first release {first.date().isoformat()} ({age_label}) -- newly registered package")
    return _signal("package_age", SIGNAL_NEGATIVE,
                   f"first release {first.date().isoformat()} ({age_label})")


def _release_cadence_signal(dates: list[datetime]) -> dict:
    # Distinct calendar days, not file timestamps: one release uploading
    # several files must not look like a burst.
    days = sorted({dt.date() for dt in dates})
    if len(days) < 2:
        return _signal("release_cadence", SIGNAL_UNKNOWN, "fewer than 2 distinct release dates")
    span = (days[-1] - days[0]).days
    today = datetime.now(timezone.utc).date()
    recent_cutoff = today - timedelta(days=RECENT_CADENCE_DAYS)
    young = (today - days[0]).days < NEW_PACKAGE_DAYS

    # Sliding window, not total span: an old, established package can still
    # show a burst (that is exactly the compromise pattern), so count the
    # most release days that fit in ANY CADENCE_BURST_DAYS window -- but
    # only a window that reaches into the recent period counts as
    # suspicious; a historical flurry is just how the package grew.
    start = 0
    best = 1
    best_recent = 0
    for end in range(len(days)):
        while (days[end] - days[start]).days > CADENCE_BURST_DAYS:
            start += 1
        count = end - start + 1
        best = max(best, count)
        if days[end] >= recent_cutoff:
            best_recent = max(best_recent, count)

    if best >= CADENCE_MIN_RELEASES and (young or best_recent >= CADENCE_MIN_RELEASES):
        if best_recent >= CADENCE_MIN_RELEASES:
            return _signal("release_cadence", SIGNAL_POSITIVE,
                           f"{best_recent} release days within a {CADENCE_BURST_DAYS}-day window "
                           f"in the last {RECENT_CADENCE_DAYS} days -- publish burst")
        return _signal("release_cadence", SIGNAL_POSITIVE,
                       f"{best} release days within a {CADENCE_BURST_DAYS}-day window on a "
                       f"newly registered package -- publish burst")
    if best >= CADENCE_MIN_RELEASES:
        return _signal("release_cadence", SIGNAL_NEGATIVE,
                       f"largest burst is historical: {best} release days within a "
                       f"{CADENCE_BURST_DAYS}-day window, none in the last "
                       f"{RECENT_CADENCE_DAYS} days")
    return _signal("release_cadence", SIGNAL_NEGATIVE,
                   f"at most {best} release days in any {CADENCE_BURST_DAYS}-day window "
                   f"({len(days)} release days over {span} days)")


def _download_value(meta: object, ecosystem: str) -> tuple[Optional[int], str]:
    """(download count, source) or (None, reason it is unavailable)."""
    if not isinstance(meta, dict):
        return None, "no registry metadata"
    if ecosystem == "rust":
        crate = meta.get("crate")
        if crate is not None:
            if not isinstance(crate, dict):
                return None, "crate metadata is malformed"
            for field in ("recent_downloads", "downloads"):
                if field in crate:
                    count = _as_count(crate.get(field))
                    if count is None:
                        return None, f"crate.{field} is malformed"
                    return count, f"crate.{field}"
    if "downloads" in meta:
        raw = meta.get("downloads")
        count = _as_count(raw)
        if count is not None:
            return count, "downloads"
        if isinstance(raw, dict):
            for field in ("last_month", "monthly", "weekly", "total"):
                if field in raw:
                    count = _as_count(raw.get(field))
                    if count is None:
                        return None, f"downloads.{field} is malformed"
                    return count, f"downloads.{field}"
            return None, "downloads object has no recognized count"
        return None, "downloads field is malformed"
    return None, "downloads are not provided by this registry's metadata"


def _downloads_signal(meta: object, ecosystem: str) -> dict:
    count, source = _download_value(meta, ecosystem)
    if count is None:
        return _signal("downloads", SIGNAL_UNKNOWN, source)
    if count < LOW_DOWNLOADS:
        return _signal("downloads", SIGNAL_POSITIVE, f"{source} = {count} (< {LOW_DOWNLOADS})")
    return _signal("downloads", SIGNAL_NEGATIVE, f"{source} = {count}")


def _maintainer_identities(meta: object, ecosystem: str) -> tuple[list[str], str]:
    """
    (sorted identities, field state) where field state is "ok" (fields were
    present and readable), "absent" (the registry document carries no such
    fields) or "malformed" (present but the wrong shape).
    """
    if not isinstance(meta, dict):
        return [], "absent"
    identities: set[str] = set()
    found_fields = False
    malformed = False

    if ecosystem == "PyPI":
        info = meta.get("info")
        if info is None:
            return [], "absent"
        if not isinstance(info, dict):
            return [], "malformed"
        for field in ("author", "maintainer", "author_email", "maintainer_email"):
            if field not in info:
                continue
            found_fields = True
            raw = info.get(field)
            if raw is None:
                continue
            if not isinstance(raw, str):
                malformed = True
                continue
            if raw.strip():
                identities.add(raw.strip())
    elif ecosystem == "npm":
        if "maintainers" in meta:
            found_fields = True
            maintainers = meta.get("maintainers")
            if not isinstance(maintainers, list):
                return [], "malformed"
            for index, item in enumerate(maintainers):
                if index >= MAX_MAINTAINER_ENTRIES:
                    break
                if isinstance(item, dict):
                    ident = _as_str(item.get("name")) or _as_str(item.get("email"))
                elif isinstance(item, str):
                    ident = _as_str(item)
                else:
                    malformed = True
                    continue
                if ident:
                    identities.add(ident)
        if "author" in meta:
            found_fields = True
            author = meta.get("author")
            if isinstance(author, dict):
                ident = _as_str(author.get("name")) or _as_str(author.get("email"))
            elif isinstance(author, str):
                ident = _as_str(author)
            else:
                ident = None
                if author is not None:
                    malformed = True
            if ident:
                identities.add(ident)
    else:
        # The cached crates.io document has no owner list (that is a
        # separate endpoint VSac does not fetch).
        return [], "absent"

    if not found_fields:
        return sorted(identities), "absent"
    if malformed and not identities:
        return [], "malformed"
    return sorted(identities), "ok"


def _npm_publisher_change(meta: dict) -> tuple[Optional[bool], str]:
    """
    Recent-publisher-takeover check from npm's per-version `_npmUser` and
    `time` maps. True (takeover pattern), False (no pattern), or None when
    the document has no publisher history.
    """
    versions = meta.get("versions")
    if not isinstance(versions, dict):
        return None, "version history is not available"
    time_map = meta.get("time")
    events: list[tuple[datetime, str]] = []
    for index, (version, manifest) in enumerate(versions.items()):
        if index >= MAX_VERSION_SCAN:
            break
        if not isinstance(manifest, dict):
            continue
        user = manifest.get("_npmUser")
        if isinstance(user, dict):
            publisher = _as_str(user.get("name")) or _as_str(user.get("email"))
        else:
            publisher = _as_str(user)
        published = _parse_date(time_map.get(version)) if isinstance(time_map, dict) else None
        if publisher and published:
            events.append((published, publisher))
    if not events:
        return None, "no per-release publisher history in registry metadata"
    events.sort()
    publishers = sorted({publisher for _, publisher in events})
    first_publisher = events[0][1]
    latest_time, latest_publisher = events[-1]
    latest_age = _age_days(latest_time)
    package_age = _age_days(events[0][0])
    if (latest_publisher != first_publisher
            and latest_age < RECENT_PUBLISHER_DAYS
            and package_age > TAKEOVER_MIN_PACKAGE_AGE_DAYS):
        return True, (f"publisher changed from {first_publisher} to {latest_publisher}; "
                      f"latest release {latest_age} days ago on a package first published "
                      f"{package_age} days ago")
    return False, f"{len(publishers)} publisher(s) across releases; latest {latest_publisher}"


def _maintainers_signal(meta: object, ecosystem: str) -> dict:
    identities, field_state = _maintainer_identities(meta, ecosystem)
    if field_state == "absent":
        return _signal("maintainers", SIGNAL_UNKNOWN,
                       "registry metadata carries no author/maintainer fields")
    if field_state == "malformed":
        return _signal("maintainers", SIGNAL_UNKNOWN, "author/maintainer metadata is malformed")
    if not identities:
        # PyPI's info object always carries author/maintainer keys, usually
        # null or "" on legacy packages: that is unset metadata, not
        # evidence, so it stays unknown. npm's maintainers list, when
        # present, is meaningful -- an empty one is a real signal.
        if ecosystem == "npm" and isinstance(meta, dict) and "maintainers" in meta:
            return _signal("maintainers", SIGNAL_POSITIVE,
                           "npm maintainers list is present but empty -- no maintainer identity recorded")
        return _signal("maintainers", SIGNAL_UNKNOWN,
                       "author/maintainer fields are present but unset -- no identity to assess")
    if ecosystem == "npm":
        changed, observation = _npm_publisher_change(meta)
        if changed is True:
            return _signal("maintainers", SIGNAL_POSITIVE, observation)
        if changed is False:
            return _signal("maintainers", SIGNAL_NEGATIVE,
                           f"{len(identities)} author/maintainer identity(ies); {observation}")
        return _signal("maintainers", SIGNAL_UNKNOWN,
                       f"{len(identities)} author/maintainer identity(ies); {observation}")
    return _signal("maintainers", SIGNAL_UNKNOWN,
                   f"{len(identities)} author/maintainer identity(ies); "
                   f"maintainer history is not exposed by this registry")


def _provenance_signal(meta: object, ecosystem: str) -> dict:
    if not isinstance(meta, dict):
        return _signal("provenance", SIGNAL_UNKNOWN, "no registry metadata")
    if ecosystem != "npm":
        label = {"PyPI": "PyPI JSON API", "rust": "crates.io API"}.get(
            ecosystem, f"{ecosystem} registry metadata")
        return _signal("provenance", SIGNAL_UNKNOWN,
                       f"provenance/trusted-publishing indicators are not exposed by the {label}")
    versions = meta.get("versions")
    if not isinstance(versions, dict) or not versions:
        return _signal("provenance", SIGNAL_UNKNOWN, "npm version manifests are unavailable")

    latest: Optional[str] = None
    dist_tags = meta.get("dist-tags")
    if isinstance(dist_tags, dict):
        candidate = dist_tags.get("latest")
        # The latest manifest must be a usable object before it can be
        # judged signed or unsigned -- a malformed one is unknown, never
        # "attestation missing".
        if (isinstance(candidate, str) and candidate in versions
                and isinstance(versions.get(candidate), dict)):
            latest = candidate
    if latest is None:
        time_map = meta.get("time")
        if isinstance(time_map, dict):
            dated = []
            for index, version in enumerate(versions):
                if index >= MAX_VERSION_SCAN:
                    break
                if not isinstance(versions.get(version), dict):
                    continue
                published = _parse_date(time_map.get(version))
                if published is not None:
                    dated.append((published, version))
            if dated:
                latest = max(dated)[1]

    signed: list[str] = []
    for index, (version, manifest) in enumerate(versions.items()):
        if index >= MAX_VERSION_SCAN:
            break
        if not isinstance(manifest, dict):
            continue
        dist = manifest.get("dist")
        if not isinstance(dist, dict):
            continue
        attestations = dist.get("attestations")
        if isinstance(attestations, dict) and (
            attestations.get("provenance") is not None or _as_str(attestations.get("url"))
        ):
            signed.append(version)

    if latest is None:
        if signed:
            return _signal("provenance", SIGNAL_UNKNOWN,
                           f"provenance attestation present for {len(signed)} version(s) but the "
                           f"latest version cannot be determined")
        return _signal("provenance", SIGNAL_UNKNOWN,
                       "no provenance attestation published (npm does not require it; "
                       "absence alone is not evidence of slopsquatting)")
    if latest in signed:
        return _signal("provenance", SIGNAL_NEGATIVE,
                       f"npm provenance attestation present for latest version {latest}")
    if signed:
        return _signal("provenance", SIGNAL_POSITIVE,
                       f"provenance attestation present for {len(signed)} version(s) but not "
                       f"for latest {latest} -- attestation removed")
    return _signal("provenance", SIGNAL_UNKNOWN,
                   "no provenance attestation published (npm does not require it; "
                   "absence alone is not evidence of slopsquatting)")


def _levenshtein_within(a: str, b: str, limit: int) -> int:
    """
    Levenshtein distance between a and b, capped at limit + 1.

    Returns the exact distance when it is <= limit, else limit + 1.
    Bounded: callers cap input lengths, and a DP row whose minimum already
    exceeds the limit abandons the computation (row minima never decrease).
    """
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        if min(current) > limit:
            return limit + 1
        previous = current
    return min(previous[-1], limit + 1)


def _is_popular(normalized: str, ecosystem: str) -> bool:
    return any(normalize_name(name, ecosystem) == normalized
               for name in POPULAR_PACKAGES.get(ecosystem, ()))


def _name_distance_signal(name: str, ecosystem: str) -> dict:
    popular = POPULAR_PACKAGES.get(ecosystem, ())
    if not popular:
        return _signal("name_distance", SIGNAL_UNKNOWN,
                       f"no curated popular-name list for ecosystem {ecosystem}")
    if not isinstance(name, str) or not name:
        return _signal("name_distance", SIGNAL_UNKNOWN, "package name is not a usable string")
    if len(name) > MAX_NAME_LEN:
        return _signal("name_distance", SIGNAL_UNKNOWN,
                       f"package name is {len(name)} characters -- too long for bounded comparison")

    exact = normalize_name(name, ecosystem)
    for popular_name in popular:
        if exact == normalize_name(popular_name, ecosystem):
            return _signal("name_distance", SIGNAL_NEGATIVE,
                           f"exact match to popular package {popular_name!r}")

    # NFKC folds full-width and compatibility forms to their canonical
    # spelling, so a homoglyph variant is compared as what it imitates.
    fuzzy = normalize_name(unicodedata.normalize("NFKC", name), ecosystem)
    if fuzzy != exact:
        for popular_name in popular:
            if fuzzy == normalize_name(popular_name, ecosystem):
                return _signal("name_distance", SIGNAL_POSITIVE,
                               f"name {name!r} is a Unicode-normalized variant of popular "
                               f"package {popular_name!r}")

    if len(fuzzy) < MIN_FUZZY_NAME_LEN:
        return _signal("name_distance", SIGNAL_NEGATIVE,
                       f"name {name!r} is shorter than {MIN_FUZZY_NAME_LEN} characters -- "
                       f"exact popular-name match only")

    best_name = None
    best = MAX_EDIT_DISTANCE + 1
    for popular_name in popular:
        distance = _levenshtein_within(fuzzy, normalize_name(popular_name, ecosystem),
                                       MAX_EDIT_DISTANCE)
        if distance < best:
            best, best_name = distance, popular_name

    if best > MAX_EDIT_DISTANCE:
        return _signal("name_distance", SIGNAL_NEGATIVE,
                       f"no popular {ecosystem} name within edit distance {MAX_EDIT_DISTANCE}")
    if best <= 1 or len(fuzzy) >= 6:
        return _signal("name_distance", SIGNAL_POSITIVE,
                       f"close to popular {ecosystem} package {best_name!r} (edit distance {best})")
    return _signal("name_distance", SIGNAL_NEGATIVE,
                   f"closest popular package {best_name!r} at edit distance {best}")


def _registry_name(meta: object, ecosystem: str) -> tuple[Optional[str], Optional[str]]:
    """(registry-reported exact name, reason it is unavailable)."""
    if not isinstance(meta, dict):
        return None, "no registry metadata"
    if ecosystem == "PyPI":
        info = meta.get("info")
        if info is None:
            return None, "registry metadata has no info object"
        if not isinstance(info, dict):
            return None, "info metadata is malformed"
        raw = info.get("name")
    elif ecosystem == "npm":
        raw = meta.get("name")
    elif ecosystem == "rust":
        crate = meta.get("crate")
        if crate is None:
            return None, "registry metadata has no crate object"
        if not isinstance(crate, dict):
            return None, "crate metadata is malformed"
        raw = crate.get("name")
    else:
        return None, f"unknown ecosystem {ecosystem}"
    if raw is None:
        return None, "registry metadata does not report a package name"
    value = _as_str(raw)
    if value is None:
        return None, "registry-reported package name is malformed"
    return value, None


def _name_collision_signal(name: str, meta: object, ecosystem: str) -> dict:
    if not isinstance(name, str) or not name:
        return _signal("name_collision", SIGNAL_UNKNOWN, "package name is not a usable string")
    normalized = normalize_name(name, ecosystem)

    if name != normalized and ecosystem == "npm":
        target = (f"; it normalizes onto popular package {normalized!r}"
                  if _is_popular(normalized, ecosystem) else "")
        return _signal("name_collision", SIGNAL_POSITIVE,
                       f"exact name {name!r} is not npm-canonical {normalized!r} -- exact and "
                       f"normalized lookups can resolve to different packages{target}")

    reported, problem = _registry_name(meta, ecosystem)
    if reported is None:
        return _signal("name_collision", SIGNAL_UNKNOWN, problem or "registry name is unavailable")
    reported_normalized = normalize_name(reported, ecosystem)
    if reported_normalized != normalized:
        return _signal("name_collision", SIGNAL_POSITIVE,
                       f"registry reports {reported!r} (normalizes to {reported_normalized!r}) "
                       f"but the dependency is {name!r} (normalizes to {normalized!r})")
    if name != normalized or reported != name:
        return _signal("name_collision", SIGNAL_NEGATIVE,
                       f"requested {name!r}, registry {reported!r} -- the same project under "
                       f"name normalization")
    return _signal("name_collision", SIGNAL_NEGATIVE,
                   f"name {name!r} is canonical and matches the registry")


def _signals_from_dates(name: str, meta: object, ecosystem: str,
                        dates: list[datetime]) -> list[dict]:
    # Fixed order: the signal list is part of the finding, so it must be
    # deterministic across runs.
    return [
        _package_age_signal(dates),
        _release_cadence_signal(dates),
        _downloads_signal(meta, ecosystem),
        _maintainers_signal(meta, ecosystem),
        _provenance_signal(meta, ecosystem),
        _name_distance_signal(name, ecosystem),
        _name_collision_signal(name, meta, ecosystem),
    ]


def evaluate_signals(name: str, meta: Optional[dict], ecosystem: str = "PyPI") -> list[dict]:
    """
    Run every VS-I3 metadata signal against one package.

    Returns a bounded list of {"name", "state", "observation"} dicts, one
    per heuristic, in a fixed order. This never touches the cache: the
    caller supplies the registry metadata blob it already has, and a
    missing blob turns every metadata-derived signal into "unknown", never
    into a false negative observation.
    """
    dates = _sorted_dates(registry_dates(meta, ecosystem))
    return _signals_from_dates(name, meta, ecosystem, dates)


def _finding_severity(signals: list[dict]) -> str:
    """
    Severity for the one metadata/signal finding, per the amended policy
    (DECISIONS.md §6/§18):

      - a positive name-based signal (name_distance/name_collision), or
        two or more independent positive metadata signals -> "high"
      - exactly one positive metadata signal -> "medium"

    Never "info": a positive signal is always a real finding. The caller
    only reaches this with at least one positive.
    """
    positive = {s["name"] for s in signals if s["state"] == SIGNAL_POSITIVE}
    if positive & NAME_SIGNALS or len(positive) >= 2:
        return "high"
    return "medium"


def evaluate(name: str, meta: Optional[dict], ecosystem: str = "PyPI") -> list[dict]:
    """
    Run the full slopsquatting heuristic against cached registry
    metadata for one package. Returns a list of finding dicts (type
    "slopsquatting" or "supply chain"), possibly empty.

    Does NOT check "not found on registry" — that's a registry_status
    check the caller (scan.py) already has and should surface itself,
    since it isn't specific to slopsquatting.
    """
    findings: list[dict] = []
    dates = _sorted_dates(registry_dates(meta, ecosystem))

    if dates:
        last_age = _age_days(dates[-1])
        if last_age > STALE_YEARS * 365:
            findings.append({
                "type": "supply chain", "id": "STALE",
                "detail": f"last updated {last_age // 365} years ago (as of last refresh)",
            })

    # One finding for all positive metadata signals: the signals list keeps
    # each one separate and explainable, but severity is per finding. A lone
    # weak metadata signal is MEDIUM; name-based signals or two independent
    # positives are HIGH (see _finding_severity and DECISIONS §18).
    signals = _signals_from_dates(name, meta, ecosystem, dates)
    positives = [s for s in signals if s["state"] == SIGNAL_POSITIVE]
    if positives:
        detail = "slopsquatting signals: " + "; ".join(
            f"{s['name']} -- {s['observation']}" for s in positives)
        findings.append({
            "type": "slopsquatting",
            "severity": _finding_severity(signals),
            "detail": _clip(detail, MAX_DETAIL_LEN),
            "signals": signals,
        })

    if has_sloppy_name(name, ecosystem=ecosystem):
        findings.append({
            "type": "slopsquatting",
            "detail": "name matches a pattern commonly seen in AI-hallucinated packages",
        })

    return findings
