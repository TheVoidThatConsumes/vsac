"""CVSS regressions: VS-09 (v4/v2 ignored, unparseable silently INFO) and
VS-I1 (exact CVSS v4.0 Base scoring, replacing the conservative floor)."""

from __future__ import annotations

import hashlib
import json
import re

import pytest

from vsac import cvss


def _v4(metrics: dict) -> str:
    return "CVSS:4.0/" + "/".join(f"{k}:{v}" for k, v in metrics.items())


# ---------------------------------------------------------------- VS-09

def test_vs09_v3_exact_score_unchanged():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss.base_score(vector) == 9.8
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "critical"


def test_vs09_v2_score_is_computed():
    vector = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
    score = cvss.v2_base_score(vector)
    assert score == pytest.approx(7.5)
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "high"


def test_vs09_unparseable_vector_is_not_info():
    severity = cvss.severity_for_vuln({"severity": [{"score": "not-a-cvss-vector"}]})
    assert severity == "medium", "severity data we cannot parse must not silently become INFO"


def test_vs09_no_severity_data_is_unknown():
    assert cvss.severity_for_vuln({}) == "unknown"


def test_vs09_database_specific_word_still_wins():
    vuln = {"database_specific": {"severity": "MODERATE"},
            "severity": [{"score": "garbage"}]}
    assert cvss.severity_for_vuln(vuln) == "medium"


# ---------------------------------------------------------------- VS-28

def test_vs28_non_dict_severity_entry_is_medium_not_info():
    assert cvss.severity_for_vuln({"severity": ["garbage"]}) == "medium"
    assert cvss.severity_for_vuln({"severity": {"score": "CVSS:3.1/AV:N"}}) == "medium"
    assert cvss.severity_for_vuln({"severity": [{"type": "CVSS_V3"}]}) == "medium"


# ---------------------------------------------------------------- VS-I1
#
# Official FIRST CVSS v4.0 Examples Document vectors with their published
# Base (CVSS-B) scores -- https://www.first.org/cvss/v4.0/examples.
# `macrovector` is EQ1 EQ2 EQ3 EQ4 EQ5 EQ6 (spec Tables 24-30) and `interp`
# marks vectors whose score is interpolated inside the MacroVector rather
# than equal to its lookup-table entry. EQ5 is always 0 for a Base score.

OFFICIAL_V4_EXAMPLES = [
    # CVE-2024-23897: all vulnerable and subsequent impacts high
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0, "000100", False),
    # CVE-2026-77810: distributed compute, subsequent-system high impact
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 9.4, "100100", False),
    # CVE-2020-3549: on-path attacker, UI:P
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.7, "110200", False),
    # CVE-2022-41741: same MacroVector as above but interpolated down
    ("CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.3, "110200", True),
    # CVE-2023-3089: AT:P with mixed vulnerable-system impact
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N", 8.3, "011200", True),
    # CVE-2021-44714: UI:A, low vulnerable-system impact
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 4.6, "102201", True),
    # CVE-2022-21830: same MacroVector, subsequent-system low impact
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.1, "102201", True),
    # CVE-2022-22186: no vulnerable-system impact, subsequent-system low
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 6.9, "002201", False),
    # CVE-2023-20048: subsequent-system impact only
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H", 6.4, "102101", True),
    # CVE-2026-31431: local kernel privilege escalation
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5, "100200", True),
    # CVE-2026-42903: network DoS, PR:L
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 7.1, "101200", True),
    # CVE-2026-114938: AT:P, all vulnerable-system impact high
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.2, "010200", False),
    # CVE-2020-28196: /V:C is Supplemental and must not change the Base score
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/V:C", 8.7, "001200", True),
    # CVE-2023-30560: physical AV, subsequent-system integrity high
    ("CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:H/SA:N/S:P/V:D", 8.3, "200100", True),
    # CVE-2022-20826: physical AV, AT:P
    ("CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 5.4, "210200", False),
]


@pytest.mark.parametrize("vector,expected,macrovector,interp", OFFICIAL_V4_EXAMPLES)
def test_vs_i1_official_first_examples(vector, expected, macrovector, interp):
    # vsac computes the exact rational score and rounds half-up; that
    # documented rule reproduces every published FIRST Base score.
    assert cvss._v4_macrovector(cvss._parse_v4_vector(vector)) == macrovector
    score = cvss.v4_base_score(vector)
    assert score == expected
    # Prove the interpolated examples are not just the table entry, and the
    # non-interpolated ones are exactly it.
    assert (score != cvss._V4_MACROVECTOR_SCORES[macrovector]) == interp


def test_vs_i1_exact_ties_round_half_up():
    # The exact interpolation value here is 4.95 -> half-up 5.0. FIRST's
    # JS calculator prints 4.9 because of binary floating point; vsac's
    # documented rule is exact arithmetic with ties rounding up.
    vector = "CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:H/SA:H"
    assert cvss.v4_base_score(vector) == 5.0


def test_vs_i1_macrovector_tables_are_pinned():
    scores = cvss._V4_MACROVECTOR_SCORES
    # Exactly the valid MacroVector shape, exactly 270 of them, no extras.
    assert len(scores) == 270
    assert all(re.fullmatch(r"[0-2][01][0-2][0-2][0-2][01]", key) for key in scores)
    assert all(0.1 <= value <= 10.0 for value in scores.values())
    # Pin the contents so a typo in an entry no test vector reaches fails.
    payload = "\n".join(f"{k}:{v}" for k, v in sorted(scores.items()))
    assert hashlib.sha256(payload.encode()).hexdigest() == (
        "c7052c7d1316acf735b717f33105aa79e863e6a0b6e0275ecd8169f228182c1d")
    payload = json.dumps([cvss._V4_MAX_COMPOSED, cvss._V4_MAX_SEVERITY], sort_keys=True)
    assert hashlib.sha256(payload.encode()).hexdigest() == (
        "44bece4d271405811d108f599e24b1316f996d30eaa15ff23f91ec5c7b037a30")


def test_vs_i1_examples_cover_every_eq_level():
    levels = {eq: set() for eq in range(6)}
    for _, _, macrovector, _ in OFFICIAL_V4_EXAMPLES:
        for eq, digit in enumerate(macrovector):
            levels[eq].add(int(digit))
    # EQ4=0 needs MSI/MSA:S (modified metrics), impossible for a Base vector.
    assert levels == {0: {0, 1, 2}, 1: {0, 1}, 2: {0, 1, 2},
                      3: {1, 2}, 4: {0}, 5: {0, 1}}


def test_vs_i1_high_impact_is_critical_not_just_not_info():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert cvss.v4_base_score(vector) == 9.3
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "critical"


def test_vs_i1_low_impact_is_low_not_medium():
    vector = "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    assert cvss.v4_base_score(vector) == 1.0
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "low"


def test_vs_i1_no_impact_is_zero_and_unknown():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
    assert cvss.v4_base_score(vector) == 0.0
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "unknown"


def test_vs_i1_threat_and_environmental_metrics_do_not_change_base_score():
    base = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    enriched = base + "/E:U/CR:L/IR:L/AR:L/MAV:P/MVC:N"
    assert cvss.v4_base_score(base) == 7.7
    assert cvss.v4_base_score(enriched) == 7.7


@pytest.mark.parametrize("vector", [
    "",
    "CVSS:4.0",
    "CVSS:4.0/",
    "CVSS:4.0/AV:N",                                            # partial
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",  # missing SA
    "CVSS:4.0/AV:F/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # bad value
    "CVSS:4.0/AV:N/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # duplicate
    "CVSS:4.0/junk/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # no colon
    "CVSS:4.0//AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # empty segment
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/",  # trailing slash
    "CVSS:4.0/AV:/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # empty value
    "CVSS:4.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # unknown version
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",              # not v4
    "not-a-cvss-vector",
])
def test_vs_i1_malformed_or_partial_v4_is_unparseable(vector):
    assert cvss.v4_base_score(vector) is None


def test_vs_i1_non_base_segments_are_ignored_not_rejected():
    # Explicit parser contract: only Base metrics are parsed. A well-formed
    # non-Base segment -- even with a value we do not interpret (E:Z) --
    # does not change the Base score. Structural junk IS rejected (above).
    base = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert cvss.v4_base_score(base + "/E:Z/MAV:Z/S:Y") == 7.7 == cvss.v4_base_score(base)


@pytest.mark.parametrize("vector", [
    "CVSS:4.0/AV:N",
    "CVSS:4.0/AV:F/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "CVSS:4.0/AV:N/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "CVSS:4.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
])
def test_vs_i1_unparseable_v4_vector_is_medium_not_info(vector):
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "medium"


# Property test: raising any single Base metric to a strictly more severe
# value must never lower the score. Values are ordered most-severe first.
_V4_MORE_SEVERE = {
    "AV": ["N", "A", "L", "P"],
    "AC": ["L", "H"],
    "AT": ["N", "P"],
    "PR": ["N", "L", "H"],
    "UI": ["N", "P", "A"],
    "VC": ["H", "L", "N"], "VI": ["H", "L", "N"], "VA": ["H", "L", "N"],
    "SC": ["H", "L", "N"], "SI": ["H", "L", "N"], "SA": ["H", "L", "N"],
}

_V4_SEEDS = [
    {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
     "VC": "H", "VI": "H", "VA": "H", "SC": "N", "SI": "N", "SA": "N"},
    {"AV": "L", "AC": "H", "AT": "P", "PR": "H", "UI": "A",
     "VC": "L", "VI": "L", "VA": "L", "SC": "L", "SI": "L", "SA": "L"},
    {"AV": "A", "AC": "L", "AT": "P", "PR": "L", "UI": "P",
     "VC": "H", "VI": "N", "VA": "L", "SC": "H", "SI": "N", "SA": "L"},
    {"AV": "P", "AC": "H", "AT": "N", "PR": "N", "UI": "P",
     "VC": "N", "VI": "H", "VA": "N", "SC": "N", "SI": "H", "SA": "N"},
]


@pytest.mark.parametrize("seed", _V4_SEEDS)
def test_vs_i1_score_is_monotonic_for_metric_improvements(seed):
    base = cvss.v4_base_score(_v4(seed))
    assert base is not None
    for metric, values in _V4_MORE_SEVERE.items():
        for more_severe in values[:values.index(seed[metric])]:
            improved = dict(seed, **{metric: more_severe})
            assert cvss.v4_base_score(_v4(improved)) >= base, (seed, metric, more_severe)
