"""CVSS regressions: VS-09 (v4/v2 ignored, unparseable silently INFO)."""

from __future__ import annotations

import pytest

from vsac import cvss


def test_vs09_v3_exact_score_unchanged():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss.base_score(vector) == 9.8
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "critical"


def test_vs09_v4_high_impact_is_not_info():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "high"


def test_vs09_v4_low_impact_is_medium():
    vector = "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "medium"


def test_vs09_v4_no_impact_is_unknown():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
    assert cvss.severity_for_vuln({"severity": [{"score": vector}]}) == "unknown"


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
