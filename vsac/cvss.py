"""
vsac/cvss.py — CVSS severity derivation, stdlib-only.

Root cause of the "every CVE is INFO" bug: OSV's `severity[].score` field
is a raw CVSS vector string (e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/
I:N/A:H"), not a precomputed qualitative word. The previous code did
`"HIGH" in score.upper()` on that vector string, which never matches
(the vector has no such substring), so severity silently fell through
to "unknown" -> INFO for every real CVE. Confirmed against the actual
OSV API schema and OSV maintainers' own statement that the API does not
provide a precomputed score ("Our API doesn't provide the calculated
score at the moment" -- google/osv.dev#2643).

Coverage per CVSS generation:
  - v3.0/v3.1: exact FIRST.org base-score formula (the common case).
  - v2:        exact CVSS v2 base-score formula (older OSV entries).
  - v4.0:      conservative severity FLOOR, not a score. v4's official
               score is a 270-entry MacroVector lookup table; embedding
               that table to shave a severity bucket is not worth the
               error surface. Instead any parseable v4 vector maps its
               impact metrics to at least medium (H impact -> high), so a
               v4-only advisory can never be silently INFO/non-gating.
  - anything with severity data that we cannot parse at all: "medium",
    not "unknown". "unknown" (-> INFO) is reserved for entries that carry
    NO severity information, never for "we saw a vector and gave up" --
    that silent downgrade is the bug this module exists to prevent.

GHSA-sourced entries sometimes carry a plain-word severity under
`database_specific.severity` instead of/in addition to a vector -- that's
checked first since it's cheaper and already authoritative when present.
"""

from __future__ import annotations

import math
from typing import Optional

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}

# CVSS v2 metric weights (FIRST.org v2 guide).
_V2_AV = {"L": 0.395, "A": 0.646, "N": 1.0}
_V2_AC = {"H": 0.35, "M": 0.61, "L": 0.71}
_V2_AU = {"M": 0.45, "S": 0.56, "N": 0.704}
_V2_CIA = {"N": 0.0, "P": 0.275, "C": 0.660}

# CVSS v4 impact metric ordering, used only for the conservative floor.
_V4_IMPACT = {"N": 1, "L": 2, "H": 3}

_QUALITATIVE_WORDS = {"CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW", "NONE"}
_WORD_TO_SEVERITY = {
    "CRITICAL": "critical", "HIGH": "high",
    "MEDIUM": "medium", "MODERATE": "medium",
    "LOW": "low", "NONE": "unknown",
}

_SEVERITY_RANK = {
    "unknown": 0, "none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}


def _max_severity(a: str, b: str) -> str:
    return a if _SEVERITY_RANK.get(a, 0) >= _SEVERITY_RANK.get(b, 0) else b


def _roundup(value: float) -> float:
    """CVSS spec's specific round-up-to-1-decimal rule, not plain round()."""
    int_value = round(value * 100000)
    if int_value % 10000 == 0:
        return int_value / 100000
    return (math.floor(int_value / 10000) + 1) / 10.0


def _parse_vector(vector: str) -> Optional[dict]:
    if not vector.startswith("CVSS:3"):
        return None
    parts = {}
    for segment in vector.split("/")[1:]:
        if ":" not in segment:
            continue
        k, v = segment.split(":", 1)
        parts[k] = v
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not required.issubset(parts):
        return None
    return parts


def base_score(vector: str) -> Optional[float]:
    """Exact CVSS v3.x base score (0.0-10.0) for a vector string, or None if unparseable."""
    m = _parse_vector(vector)
    if m is None:
        return None

    try:
        av = _AV[m["AV"]]
        ac = _AC[m["AC"]]
        ui = _UI[m["UI"]]
        scope_changed = m["S"] == "C"
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[m["PR"]]
        c, i, a = _CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]]
    except KeyError:
        return None

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0

    if scope_changed:
        return min(_roundup(1.08 * (impact + exploitability)), 10.0)
    return min(_roundup(impact + exploitability), 10.0)


def _is_v2_vector(vector: str) -> bool:
    if vector.startswith("CVSS:2"):
        return True
    # A prefix-less v2 vector has Au and no PR/UI/S (which only v3+ has);
    # without that distinction a prefix-less v3 vector would be
    # misclassified as v2 and become "unparseable".
    return vector.startswith("AV:") and "Au:" in vector and "PR:" not in vector


def _parse_v2_vector(vector: str) -> Optional[dict]:
    body = vector[len("CVSS:2.0/"):] if vector.startswith("CVSS:2.0/") else vector
    parts = {}
    for segment in body.split("/"):
        if ":" not in segment:
            continue
        k, v = segment.split(":", 1)
        parts[k] = v
    required = {"AV", "AC", "Au", "C", "I", "A"}
    if not required.issubset(parts):
        return None
    return parts


def v2_base_score(vector: str) -> Optional[float]:
    """Exact CVSS v2 base score (0.0-10.0) for a v2 vector, or None if unparseable."""
    m = _parse_v2_vector(vector)
    if m is None:
        return None
    try:
        av = _V2_AV[m["AV"]]
        ac = _V2_AC[m["AC"]]
        au = _V2_AU[m["Au"]]
        c, i, a = _V2_CIA[m["C"]], _V2_CIA[m["I"]], _V2_CIA[m["A"]]
    except KeyError:
        return None

    impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a))
    exploitability = 20 * av * ac * au
    f_impact = 0.0 if impact == 0 else 1.176
    return max(0.0, min(10.0, round(((0.6 * impact) + (0.4 * exploitability) - 1.5) * f_impact, 1)))


def _v4_conservative_severity(vector: str) -> Optional[str]:
    """
    Conservative severity floor for a CVSS v4.0 vector: never lower than
    the true rating's gating relevance. Not a score -- see module docstring.
    """
    if not vector.startswith("CVSS:4"):
        return None
    parts = {}
    for segment in vector.split("/")[1:]:
        if ":" not in segment:
            continue
        k, v = segment.split(":", 1)
        parts[k] = v
    impacts = [parts[k] for k in ("VC", "VI", "VA", "SC", "SI", "SA") if k in parts]
    if not impacts or any(v not in _V4_IMPACT for v in impacts):
        return None
    worst = max(impacts, key=lambda v: _V4_IMPACT[v])
    if worst == "N":
        return "unknown"
    if worst == "H":
        return "high"
    return "medium"


def score_to_severity(score: float) -> str:
    """Standard CVSS v3.x qualitative severity rating bucketing."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "unknown"


def severity_for_vuln(vuln: dict) -> str:
    """
    Determine the qualitative severity for one raw OSV vuln entry.
    Checks, in order:
      1. database_specific.severity (GHSA plain-word convention, when present)
      2. Highest severity across all CVSS_V2/V3/V4 vector entries
      3. "medium" if severity vectors exist but none are parseable
         (fail visible -- never silently INFO)
      4. "unknown" only when the entry carries no severity data at all
    """
    db_specific = vuln.get("database_specific", {})
    if isinstance(db_specific, dict):
        word = str(db_specific.get("severity", "")).upper()
        if word in _QUALITATIVE_WORDS:
            return _WORD_TO_SEVERITY[word]

    best = "unknown"
    saw_unparseable = False
    severity_entries = vuln.get("severity", [])
    if not isinstance(severity_entries, list):
        # Severity data exists but in a shape we cannot read: fail visible.
        saw_unparseable = True
        severity_entries = []
    for sev_entry in severity_entries:
        if not isinstance(sev_entry, dict):
            # A malformed entry is still evidence that severity data was
            # supplied -- never downgrade it to silent INFO.
            saw_unparseable = True
            continue
        vector = str(sev_entry.get("score", "") or "")
        if not vector:
            saw_unparseable = True
            continue

        candidate: Optional[str]
        if vector.startswith("CVSS:4"):
            candidate = _v4_conservative_severity(vector)
        elif _is_v2_vector(vector):
            v2_score = v2_base_score(vector)
            candidate = score_to_severity(v2_score) if v2_score is not None else None
        else:
            v3_score = base_score(vector)
            candidate = score_to_severity(v3_score) if v3_score is not None else None

        if candidate is None:
            saw_unparseable = True
        else:
            best = _max_severity(best, candidate)

    if best != "unknown":
        return best
    if saw_unparseable:
        return "medium"
    return "unknown"
