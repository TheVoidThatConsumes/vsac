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
  - v4.0:      exact CVSS v4.0 Base score (VS-I1). v4 has no closed-form
               formula: the Base metrics are folded into a MacroVector
               (EQ1-EQ6), scored from FIRST's 270-entry lookup table,
               and refined by a mean-distance interpolation toward the
               next-lower MacroVector(s). Implemented from the FIRST
               CVSS v4.0 Specification Document §8.2 ("CVSS v4.0
               Scoring using MacroVectors and Interpolation", Tables
               24-30) and §8.3, using the reference calculator's
               cvss_lookup.js table. Arithmetic is exact (rational) and
               the final score is rounded half-up to one decimal; v2 and
               v3 handling is unchanged.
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
from fractions import Fraction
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

# ---------------------------------------------------------------------------
# CVSS v4.0 Base scoring data (VS-I1)
#
# v4.0 is not a closed formula. Per the FIRST CVSS v4.0 Specification
# Document §8.2 ("CVSS v4.0 Scoring using MacroVectors and
# Interpolation"), the Base metrics are first mapped to six
# equivalence-class values EQ1-EQ6 (Tables 24-30); the MacroVector
# "EQ1EQ2EQ3EQ4EQ5EQ6" selects a score from a 270-entry lookup table
# (§8.3); a vector inside the MacroVector is then scored as that
# MacroVector's score minus the mean proportional severity distance to
# the next-lower MacroVector(s).
#
# Only Base metrics participate. Threat/Environmental metrics, when
# present in the string, are ignored exactly as v3's base_score ignores
# them: a Base score assumes their worst-case defaults (E:A, CR:H,
# IR:H, AR:H), which pins EQ5 to 0.
# ---------------------------------------------------------------------------

_V4_BASE_METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")

# Legal Base metric values (spec Table 23).
_V4_VALUES = {
    "AV": frozenset("NALP"),
    "AC": frozenset("LH"),
    "AT": frozenset("NP"),
    "PR": frozenset("NLH"),
    "UI": frozenset("NPA"),
    "VC": frozenset("HLN"), "VI": frozenset("HLN"), "VA": frozenset("HLN"),
    "SC": frozenset("HLN"), "SI": frozenset("HLN"), "SA": frozenset("HLN"),
}

# Per-metric severity levels, in steps, used to measure "severity
# distance" (§8.2: the number of consecutive stepwise changes needed to
# transform one vector into another). SI/SA keep the modified-only "S"
# (Safety) level so the official highest-severity compositions stay
# representable.
_V4_LEVELS = {
    "AV": {"N": 0, "A": 1, "L": 2, "P": 3},
    "PR": {"N": 0, "L": 1, "H": 2},
    "UI": {"N": 0, "P": 1, "A": 2},
    "AC": {"L": 0, "H": 1},
    "AT": {"N": 0, "P": 1},
    "VC": {"H": 0, "L": 1, "N": 2},
    "VI": {"H": 0, "L": 1, "N": 2},
    "VA": {"H": 0, "L": 1, "N": 2},
    "SC": {"H": 1, "L": 2, "N": 3},
    "SI": {"S": 0, "H": 1, "L": 2, "N": 3},
    "SA": {"S": 0, "H": 1, "L": 2, "N": 3},
    "CR": {"H": 0, "M": 1, "L": 2},
    "IR": {"H": 0, "M": 1, "L": 2},
    "AR": {"H": 0, "M": 1, "L": 2},
}

# Highest-severity vector(s) of each MacroVector level (spec Tables
# 24-30; the reference calculator's max_composed.js). EQ3 and EQ6 are
# joint, hence the nested mapping keyed by [EQ3][EQ6].
_V4_MAX_COMPOSED = {
    "eq1": {
        0: ["AV:N/PR:N/UI:N/"],
        1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    "eq2": {
        0: ["AC:L/AT:N/"],
        1: ["AC:H/AT:N/", "AC:L/AT:P/"],
    },
    "eq3": {
        0: {
            0: ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            1: ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/",
                "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"],
        },
        1: {
            0: ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/",
                "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
            1: ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
                "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
                "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"],
        },
        2: {
            1: ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"],
        },
    },
    "eq4": {
        0: ["SC:H/SI:S/SA:S/"],
        1: ["SC:H/SI:H/SA:H/"],
        2: ["SC:L/SI:L/SA:L/"],
    },
    "eq5": {
        0: ["E:A/"],
        1: ["E:P/"],
        2: ["E:U/"],
    },
}

# Depth of each MacroVector per EQ (spec §8.2: "the depth of a
# MacroVector is the maximum severity distance between the highest
# severity vector(s) and the lowest severity vector(s)"); the reference
# calculator's max_severity.js, in severity-distance steps.
_V4_MAX_SEVERITY = {
    "eq1": {0: 1, 1: 4, 2: 5},
    "eq2": {0: 1, 1: 2},
    "eq3eq6": {0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}},
    "eq4": {0: 6, 1: 5, 2: 4},
    "eq5": {0: 1, 1: 1, 2: 1},
}

# MacroVector scores (spec §8.3; the reference calculator's
# cvss_lookup.js). All 270 MacroVectors.
_V4_MACROVECTOR_SCORES = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5,
    "002201": 6.9, "002211": 5.5, "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5,
    "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9,
    "010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2,
    "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8,
    "011111": 7.2, "011120": 7, "011121": 5.9, "011200": 8.4, "011201": 7, "011210": 7.1,
    "011211": 5.2, "011220": 5, "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2,
    "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9, "110010": 8.8,
    "110011": 7.6, "110020": 7.6, "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5,
    "110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001": 7.8, "111010": 7.6,
    "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
    "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7,
    "111211": 2.9, "111220": 2.4, "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3,
    "112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5, "210010": 7.3,
    "210011": 5.3, "210020": 6, "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9,
    "210111": 4, "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5,
    "210211": 2.2, "210220": 2, "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8,
    "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
    "211111": 1.8, "211120": 2, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
    "211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4,
    "212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}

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


def _parse_v4_vector(vector: str) -> Optional[dict]:
    """
    The Base metrics of a CVSS:4.0 vector, or None if incomplete/invalid.

    Scope is deliberately explicit: only the Base metrics are parsed and
    validated. Well-formed non-Base segments (Threat, Environmental,
    Supplemental, including invalid values such as ``E:Z``) are ignored,
    because this function answers "what is the Base score" and the spec
    computes that with the worst-case defaults for those metrics. What is
    NOT tolerated: a segment that is not ``NAME:VALUE`` (no colon, empty
    name or value), an empty segment (e.g. a trailing slash), a duplicated
    metric (spec §2: "A vector string must not include the same metric
    more than once"), or a missing/illegal Base metric (spec Table 23).
    """
    if not vector.startswith("CVSS:4.0/"):
        return None
    parts = {}
    for segment in vector.split("/")[1:]:
        if ":" not in segment:
            return None
        k, v = segment.split(":", 1)
        if not k or not v or k in parts:
            return None
        parts[k] = v
    base = {}
    for metric in _V4_BASE_METRICS:
        value = parts.get(metric)
        if value not in _V4_VALUES[metric]:
            return None
        base[metric] = value
    return base


def _v4_macrovector(m: dict) -> str:
    """
    EQ1-EQ6 for a Base-metric vector (spec §8.2, Tables 24-30).

    Base scoring defaults E to A and CR/IR/AR to H (worst case), so EQ5
    is always 0 and EQ6 is 0 exactly when one of VC/VI/VA is High. MSI/MSA
    default to SI/SA, which cannot be S for Base metrics, so EQ4 is 1 when
    any subsequent-system impact is High and 2 otherwise.
    """
    av, ac, at, pr, ui = m["AV"], m["AC"], m["AT"], m["PR"], m["UI"]
    vc, vi, va = m["VC"], m["VI"], m["VA"]
    sc, si, sa = m["SC"], m["SI"], m["SA"]

    # EQ1 (Table 24): AV/PR/UI
    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2

    # EQ2 (Table 25): AC/AT
    eq2 = 0 if ac == "L" and at == "N" else 1

    # EQ3 (Table 26): VC/VI/VA
    if vc == "H" and vi == "H":
        eq3 = 0
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = 1
    else:
        eq3 = 2

    # EQ4 (Table 27): SC/SI/SA (MSI/MSA default to SI/SA, never S here)
    eq4 = 1 if sc == "H" or si == "H" or sa == "H" else 2

    # EQ5 (Table 28): E defaults to A for a Base score
    eq5 = 0

    # EQ6 (Table 29): VC/VI/VA with CR/IR/AR defaulting to H
    eq6 = 0 if vc == "H" or vi == "H" or va == "H" else 1

    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def _v4_metrics(composed: str) -> dict:
    """Split a composed highest-severity vector ("AV:N/PR:N/.../") into a dict."""
    parts = {}
    for segment in composed.split("/"):
        if ":" in segment:
            k, v = segment.split(":", 1)
            parts[k] = v
    return parts


def _v4_tenths(score: float) -> Fraction:
    """Exact value of a one-decimal table score (9.9 -> 99/10, not the float)."""
    return Fraction(str(score))


def v4_base_score(vector: str) -> Optional[float]:
    """
    Exact CVSS v4.0 Base score (0.0-10.0) for a CVSS:4.0 vector, or None
    if unparseable.

    Implements the MacroVector lookup plus mean-distance interpolation
    algorithm of the FIRST CVSS v4.0 Specification §8.2. The 270-entry
    MacroVector score table and the highest-severity-vector/depth data
    come from the reference calculator (§8.3).

    Rounding rule: the score is computed with exact rational arithmetic
    and rounded HALF-UP (a tie goes to the higher value) to one decimal,
    per §8.2 step 3 ("rounded to one decimal place"). FIRST's JavaScript
    calculator performs the same arithmetic in binary floating point, so
    at an exact tie it can print 0.1 lower (e.g. exact 4.95 -> JS 4.9).
    The exact value is used here so the result is deterministic and
    platform-independent; this never changes the qualitative severity
    bucket in practice.
    """
    m = _parse_v4_vector(vector)
    if m is None:
        return None

    # §8.2 shortcut: no impact on any system means 0.0 regardless of the
    # MacroVector table entry.
    if all(m[k] == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0

    mv = _v4_macrovector(m)
    table_score = _V4_MACROVECTOR_SCORES.get(mv)
    if table_score is None:  # pragma: no cover - every valid MacroVector is in the table
        return None
    value = _v4_tenths(table_score)
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(digit) for digit in mv)

    # 1a. Maximal scoring difference to each next-lower MacroVector. A
    # missing lower MacroVector is None and ignored below.
    def lookup(key: str) -> Optional[Fraction]:
        score = _V4_MACROVECTOR_SCORES.get(key)
        return None if score is None else _v4_tenths(score)

    eq1_lower = lookup(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    eq2_lower = lookup(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}")
    # EQ3 and EQ6 are not independent (Table 30): move the joint pair.
    if (eq3, eq6) in ((1, 1), (0, 1)):
        eq3eq6_lower = [lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")]
    elif (eq3, eq6) == (1, 0):
        eq3eq6_lower = [lookup(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")]
    elif (eq3, eq6) == (0, 0):
        # Two possible paths; the reference takes the higher-scored one.
        eq3eq6_lower = [lookup(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}"),
                        lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")]
    else:  # 21 -> 32 does not exist
        eq3eq6_lower = [lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6 + 1}")]
    eq3eq6_lower_score = max((s for s in eq3eq6_lower if s is not None), default=None)
    eq4_lower = lookup(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}")
    eq5_lower = lookup(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}")

    # 1b. Severity distance from a highest-severity vector of the same
    # MacroVector. Build every highest vector and take the first one that
    # is at least as severe as the scored vector in every metric.
    max_vectors = []
    for eq1_max in _V4_MAX_COMPOSED["eq1"][eq1]:
        for eq2_max in _V4_MAX_COMPOSED["eq2"][eq2]:
            for eq3eq6_max in _V4_MAX_COMPOSED["eq3"][eq3][eq6]:
                for eq4_max in _V4_MAX_COMPOSED["eq4"][eq4]:
                    for eq5_max in _V4_MAX_COMPOSED["eq5"][eq5]:
                        max_vectors.append(_v4_metrics(eq1_max + eq2_max + eq3eq6_max
                                                       + eq4_max + eq5_max))

    distances = None
    for max_metrics in max_vectors:
        candidate = {}
        for metric in ("AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA"):
            candidate[metric] = (_V4_LEVELS[metric][m[metric]]
                                 - _V4_LEVELS[metric][max_metrics[metric]])
        for metric in ("CR", "IR", "AR"):
            # Base scoring defaults these to H (worst case).
            candidate[metric] = (_V4_LEVELS[metric]["H"]
                                 - _V4_LEVELS[metric][max_metrics[metric]])
        if any(distance < 0 for distance in candidate.values()):
            continue
        distances = candidate
        break
    if distances is None:  # pragma: no cover - every MacroVector has a max vector
        return None

    current = {
        "eq1": distances["AV"] + distances["PR"] + distances["UI"],
        "eq2": distances["AC"] + distances["AT"],
        "eq3eq6": (distances["VC"] + distances["VI"] + distances["VA"]
                   + distances["CR"] + distances["IR"] + distances["AR"]),
        "eq4": distances["SC"] + distances["SI"] + distances["SA"],
        "eq5": 0,
    }
    lower = {
        "eq1": eq1_lower,
        "eq2": eq2_lower,
        "eq3eq6": eq3eq6_lower_score,
        "eq4": eq4_lower,
        "eq5": eq5_lower,
    }
    depth = {
        "eq1": _V4_MAX_SEVERITY["eq1"][eq1],
        "eq2": _V4_MAX_SEVERITY["eq2"][eq2],
        "eq3eq6": _V4_MAX_SEVERITY["eq3eq6"][eq3][eq6],
        "eq4": _V4_MAX_SEVERITY["eq4"][eq4],
        "eq5": _V4_MAX_SEVERITY["eq5"][eq5],
    }

    # 1c/1d. Maximal scoring difference times (severity distance / depth),
    # averaged over the EQs that have a lower MacroVector (2).
    normalized = Fraction(0)
    n_existing_lower = 0
    for eq in ("eq1", "eq2", "eq3eq6", "eq4", "eq5"):
        if lower[eq] is None:
            continue
        n_existing_lower += 1
        normalized += (value - lower[eq]) * Fraction(current[eq], depth[eq])
    mean_distance = (normalized / n_existing_lower
                     if n_existing_lower else Fraction(0))

    # 3. MacroVector score minus the mean distance, clamped to [0, 10],
    # then rounded HALF-UP to one decimal on the exact rational value.
    # (FIRST's JS calculator can differ by 0.1 at an exact tie because of
    # binary floating point -- see the docstring.)
    score = min(max(value - mean_distance, Fraction(0)), Fraction(10))
    return math.floor(score * 10 + Fraction(1, 2)) / 10.0


def score_to_severity(score: float) -> str:
    """CVSS qualitative severity bucketing (v3.x and v4.0 share the scale)."""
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
            v4_score = v4_base_score(vector)
            candidate = score_to_severity(v4_score) if v4_score is not None else None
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
