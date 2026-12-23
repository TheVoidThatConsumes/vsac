"""Slopsquatting metadata-signal regressions (VS-I3).

Each heuristic is its own named signal with a positive, negative and
unknown case; malformed registry metadata must yield unknown (never a
crash, never a false negative); a popular package is never its own
slopsquat; and metadata-only suspicion is severity-split: one weak signal
is MEDIUM, two or more (or a name-based signal) are HIGH.
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import pytest

from vsac import cache, cli, scan, schema, slopsquat
from tests.support import make_entry, old_timestamp, write_cache

SIGNAL_ORDER = [
    "package_age", "release_cadence", "downloads", "maintainers",
    "provenance", "name_distance", "name_collision",
]
METADATA_SIGNALS = set(SIGNAL_ORDER) - {"name_distance", "name_collision"}


def _by_name(signals: list[dict]) -> dict:
    return {signal["name"]: signal for signal in signals}


def _releases(*days_ago: int) -> dict:
    """PyPI releases mapping, one release per given age in days."""
    return {f"0.{index}": [{"upload_time": old_timestamp(days)}]
            for index, days in enumerate(days_ago)}


def _pypi_meta(*, releases: dict | None = None, info: dict | None = None,
               **extra) -> dict:
    meta: dict = {}
    if releases is not None:
        meta["releases"] = releases
    if info is not None:
        meta["info"] = info
    meta.update(extra)
    return meta


def _npm_meta(*, name: str = "some-pkg", versions: dict | None = None,
              time_map: dict | None = None, maintainers=None, **extra) -> dict:
    meta: dict = {"name": name}
    if versions is not None:
        meta["versions"] = versions
    if time_map is not None:
        meta["time"] = time_map
    if maintainers is not None:
        meta["maintainers"] = maintainers
    meta.update(extra)
    return meta


# ---------------------------------------------------------------- package age

def test_package_age_positive_for_new_package():
    signals = _by_name(slopsquat.evaluate_signals(
        "fresh-pkg", _pypi_meta(releases=_releases(10))))
    assert signals["package_age"]["state"] == "positive"


def test_package_age_negative_for_old_package():
    signals = _by_name(slopsquat.evaluate_signals(
        "old-pkg", _pypi_meta(releases=_releases(5 * 365))))
    assert signals["package_age"]["state"] == "negative"


def test_package_age_unknown_without_dates():
    signals = _by_name(slopsquat.evaluate_signals("no-dates", _pypi_meta(info={})))
    assert signals["package_age"]["state"] == "unknown"


# ------------------------------------------------------------ release cadence

def test_release_cadence_positive_for_publish_burst():
    signals = _by_name(slopsquat.evaluate_signals(
        "burst-pkg", _pypi_meta(releases=_releases(10, 9, 8, 7, 6, 5))))
    assert signals["release_cadence"]["state"] == "positive"
    assert "burst" in signals["release_cadence"]["observation"]


def test_release_cadence_positive_for_recent_burst_on_established_package():
    """Five releases in one week on a years-old package: the total span is
    huge, but a sliding 14-day window that reaches the recent period still
    sees the burst (the takeover case)."""
    releases = {"0.1": [{"upload_time": old_timestamp(4000)}]}
    releases.update({f"2.{index}": [{"upload_time": old_timestamp(80 - index * 2)}]
                     for index in range(5)})
    signals = _by_name(slopsquat.evaluate_signals(
        "established-pkg", _pypi_meta(releases=releases)))
    assert signals["release_cadence"]["state"] == "positive"
    assert "5 release days" in signals["release_cadence"]["observation"]


def test_release_cadence_negative_for_historical_burst_from_years_ago():
    """A final burst years ago is not suspicious now (nothing recent)."""
    releases = {"0.1": [{"upload_time": old_timestamp(2500)}]}
    releases.update({f"1.{index}": [{"upload_time": old_timestamp(2000 - index)}]
                     for index in range(6)})
    signals = _by_name(slopsquat.evaluate_signals(
        "abandoned-pkg", _pypi_meta(releases=releases)))
    assert signals["release_cadence"]["state"] == "negative"
    assert "historical" in signals["release_cadence"]["observation"]


def _jsonschema_like_meta() -> dict:
    """The 0.5.0 self-audit shape: a 14-year-old canonical package with a
    historical publish burst, steady releases since, and one maintainer."""
    releases = {f"1.{index}": [{"upload_time": old_timestamp(4400 - index)}]
                for index in range(6)}  # burst ~12 years ago
    releases.update({f"4.{index}": [{"upload_time": old_timestamp(300 - index * 60)}]
                     for index in range(4)})
    releases["4.26.0"] = [{"upload_time": old_timestamp(20)}]
    return _pypi_meta(releases=releases, info={
        "name": "jsonschema", "author": "Julian Berman", "maintainer": ""})


def test_jsonschema_shape_has_no_positive_cadence():
    meta = _jsonschema_like_meta()
    signals = _by_name(slopsquat.evaluate_signals("jsonschema", meta))
    assert signals["release_cadence"]["state"] == "negative"
    assert signals["package_age"]["state"] == "negative"


def test_jsonschema_shape_produces_no_slopsquat_finding():
    assert [finding for finding in slopsquat.evaluate("jsonschema", _jsonschema_like_meta())
            if finding["type"] == "slopsquatting"] == []


def test_release_cadence_negative_for_spread_out_releases():
    signals = _by_name(slopsquat.evaluate_signals(
        "slow-pkg", _pypi_meta(releases=_releases(2000, 1700, 1400, 1100, 800))))
    assert signals["release_cadence"]["state"] == "negative"


def test_release_cadence_unknown_for_single_release():
    signals = _by_name(slopsquat.evaluate_signals(
        "one-shot", _pypi_meta(releases=_releases(30))))
    assert signals["release_cadence"]["state"] == "unknown"


# ---------------------------------------------------------------- clock skew

def test_package_age_tolerates_sub_minute_future_timestamps():
    from datetime import datetime, timedelta, timezone
    soon = (datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat()
    signals = _by_name(slopsquat.evaluate_signals(
        "skewed-pkg", _pypi_meta(releases={"0.1": [{"upload_time": soon}]})))
    assert signals["package_age"]["state"] == "positive"  # age zero: brand new
    assert "in the future" not in signals["package_age"]["observation"]
    assert "just now" in signals["package_age"]["observation"]


def test_package_age_reports_a_real_future_date_honestly():
    signals = _by_name(slopsquat.evaluate_signals(
        "future-pkg", _pypi_meta(releases=_releases(-10))))
    assert signals["package_age"]["state"] == "positive"
    observation = signals["package_age"]["observation"]
    assert "days in the future" in observation
    assert "-10" not in observation and "-9" not in observation


# ------------------------------------------------------------------ downloads

def test_downloads_positive_for_low_npm_count():
    signals = _by_name(slopsquat.evaluate_signals(
        "quiet-pkg", _npm_meta(downloads={"last_month": 12}), "npm"))
    assert signals["downloads"]["state"] == "positive"
    assert "last_month" in signals["downloads"]["observation"]


def test_downloads_negative_for_high_count():
    signals = _by_name(slopsquat.evaluate_signals(
        "busy-pkg", _npm_meta(downloads=10_000_000), "npm"))
    assert signals["downloads"]["state"] == "negative"


def test_downloads_unknown_for_pypi_json():
    """PyPI's JSON API has no download counts -- never invent a zero."""
    signals = _by_name(slopsquat.evaluate_signals(
        "requests", _pypi_meta(info={"name": "requests"}), "PyPI"))
    assert signals["downloads"]["state"] == "unknown"


def test_downloads_malformed_is_unknown_not_false():
    signals = _by_name(slopsquat.evaluate_signals(
        "weird-pkg", _npm_meta(downloads="lots"), "npm"))
    assert signals["downloads"]["state"] == "unknown"


def test_downloads_read_from_crates_metadata():
    signals = _by_name(slopsquat.evaluate_signals(
        "tiny-crate", {"crate": {"name": "tiny-crate", "recent_downloads": 3}}, "rust"))
    assert signals["downloads"]["state"] == "positive"
    assert "recent_downloads" in signals["downloads"]["observation"]


# ---------------------------------------------------------------- maintainers

def test_maintainers_unknown_for_unset_pypi_legacy_fields():
    """PyPI always sends author/maintainer keys; null/empty is unset, not evidence."""
    signals = _by_name(slopsquat.evaluate_signals(
        "orphan-pkg", _pypi_meta(info={"author": "", "maintainer": None})))
    assert signals["maintainers"]["state"] == "unknown"


def test_maintainers_positive_for_empty_npm_maintainers():
    signals = _by_name(slopsquat.evaluate_signals(
        "orphan-pkg", _npm_meta(maintainers=[]), "npm"))
    assert signals["maintainers"]["state"] == "positive"


def test_maintainers_negative_for_stable_npm_publisher():
    meta = _npm_meta(
        maintainers=[{"name": "alice"}],
        versions={"1.0": {"_npmUser": {"name": "alice"}},
                  "1.1": {"_npmUser": {"name": "alice"}}},
        time_map={"1.0": old_timestamp(800), "1.1": old_timestamp(5)},
    )
    signals = _by_name(slopsquat.evaluate_signals("steady-pkg", meta, "npm"))
    assert signals["maintainers"]["state"] == "negative"


def test_maintainers_positive_for_recent_publisher_takeover():
    meta = _npm_meta(
        maintainers=[{"name": "bob"}],
        versions={"1.0": {"_npmUser": {"name": "alice"}},
                  "2.0": {"_npmUser": {"name": "bob"}}},
        time_map={"1.0": old_timestamp(800), "2.0": old_timestamp(5)},
    )
    signals = _by_name(slopsquat.evaluate_signals("taken-over", meta, "npm"))
    assert signals["maintainers"]["state"] == "positive"
    assert "publisher changed" in signals["maintainers"]["observation"]


def test_maintainers_unknown_when_fields_absent():
    signals = _by_name(slopsquat.evaluate_signals(
        "bare-pkg", _pypi_meta(releases=_releases(100))))
    assert signals["maintainers"]["state"] == "unknown"


def test_maintainers_malformed_is_unknown_not_crash():
    signals = _by_name(slopsquat.evaluate_signals(
        "bad-pkg", {"maintainers": "nope"}, "npm"))
    assert signals["maintainers"]["state"] == "unknown"


# ----------------------------------------------------------------- provenance

def test_provenance_negative_when_latest_attestation_present():
    meta = _npm_meta(
        versions={"1.0": {"dist": {"attestations": {"url": "https://example.invalid"}}}},
        **{"dist-tags": {"latest": "1.0"}},
    )
    signals = _by_name(slopsquat.evaluate_signals("signed-pkg", meta, "npm"))
    assert signals["provenance"]["state"] == "negative"


def test_provenance_positive_when_latest_attestation_disappeared():
    meta = _npm_meta(
        versions={
            "0.9": {"dist": {"attestations": {"provenance": {"predicateType": "x"}}}},
            "1.0": {},
        },
        **{"dist-tags": {"latest": "1.0"}},
    )
    signals = _by_name(slopsquat.evaluate_signals("dropped-attestation", meta, "npm"))
    assert signals["provenance"]["state"] == "positive"
    assert "removed" in signals["provenance"]["observation"]


def test_provenance_unknown_when_registry_has_none():
    meta = _npm_meta(versions={"1.0": {}}, **{"dist-tags": {"latest": "1.0"}})
    signals = _by_name(slopsquat.evaluate_signals("unsigned-pkg", meta, "npm"))
    assert signals["provenance"]["state"] == "unknown"


def test_provenance_unknown_for_pypi():
    """PyPI's JSON API has no per-package trusted-publishing field."""
    signals = _by_name(slopsquat.evaluate_signals(
        "requests", _pypi_meta(info={"name": "requests"}), "PyPI"))
    assert signals["provenance"]["state"] == "unknown"


def test_provenance_unknown_for_malformed_latest_manifest():
    """A non-object latest manifest must be unknown, never 'attestation missing'."""
    meta = _npm_meta(
        versions={
            "0.9": {"dist": {"attestations": {"url": "https://example.invalid"}}},
            "1.0": "not-a-manifest",
        },
        **{"dist-tags": {"latest": "1.0"}},
    )
    signals = _by_name(slopsquat.evaluate_signals("broken-pkg", meta, "npm"))
    assert signals["provenance"]["state"] == "unknown"


def test_provenance_unknown_when_latest_cannot_be_determined():
    meta = _npm_meta(versions={
        "0.9": {"dist": {"attestations": {"url": "https://example.invalid"}}},
    })
    signals = _by_name(slopsquat.evaluate_signals("no-latest", meta, "npm"))
    assert signals["provenance"]["state"] == "unknown"


# --------------------------------------------------------------- name distance

def test_name_distance_positive_for_popular_typo():
    signals = _by_name(slopsquat.evaluate_signals("reqeusts", None))
    assert signals["name_distance"]["state"] == "positive"
    assert "requests" in signals["name_distance"]["observation"]


def test_name_distance_never_flags_a_popular_package_itself():
    for ecosystem, names in slopsquat.POPULAR_PACKAGES.items():
        for name in names:
            signal = _by_name(slopsquat.evaluate_signals(name, None, ecosystem))["name_distance"]
            assert signal["state"] != "positive", f"{ecosystem}:{name} flagged itself: {signal}"


def test_name_distance_negative_for_unrelated_name():
    signals = _by_name(slopsquat.evaluate_signals("zzz-unrelated-name", None))
    assert signals["name_distance"]["state"] == "negative"


def test_short_popular_names_do_not_produce_one_edit_noise():
    # "pip" ~ pop/pie/hip and "log" ~ dog are one edit apart, but a
    # one-edit neighbour of a 3-letter popular name is not a slopsquat.
    for name in ("pop", "pie", "hip"):
        assert _by_name(slopsquat.evaluate_signals(name, None, "PyPI"))["name_distance"]["state"] == "negative"
    assert _by_name(slopsquat.evaluate_signals("dog", None, "rust"))["name_distance"]["state"] == "negative"


def test_name_distance_handles_unicode_homoglyphs():
    # Full-width "requests": NFKC folds it to the popular name, so this is a
    # homoglyph variant, not an exact match and not a far-away name.
    fullwidth = "ｒｅｑｕｅｓｔｓ"
    signal = _by_name(slopsquat.evaluate_signals(fullwidth, None, "PyPI"))["name_distance"]
    assert signal["state"] == "positive"
    assert "Unicode-normalized variant" in signal["observation"]


def test_name_distance_bounded_for_absurd_name():
    signals = _by_name(slopsquat.evaluate_signals("a" * 5000, None))
    assert signals["name_distance"]["state"] == "unknown"


def test_levenshtein_is_capped():
    assert slopsquat._levenshtein_within("requests", "reqeusts", 2) == 2
    assert slopsquat._levenshtein_within("requests", "requests", 2) == 0
    assert slopsquat._levenshtein_within("kitten", "sitting", 2) == 3  # limit + 1


# -------------------------------------------------------------- name collision

def test_name_collision_positive_for_noncanonical_npm_name():
    signals = _by_name(slopsquat.evaluate_signals("React", {"name": "React"}, "npm"))
    assert signals["name_collision"]["state"] == "positive"
    assert "react" in signals["name_collision"]["observation"]


def test_name_collision_negative_for_pypi_normalized_equivalent():
    signals = _by_name(slopsquat.evaluate_signals(
        "typing_extensions", {"info": {"name": "typing-extensions"}}, "PyPI"))
    assert signals["name_collision"]["state"] == "negative"


def test_name_collision_positive_for_registry_identity_mismatch():
    signals = _by_name(slopsquat.evaluate_signals(
        "requests", {"info": {"name": "flask"}}, "PyPI"))
    assert signals["name_collision"]["state"] == "positive"


def test_name_collision_unknown_for_malformed_registry_name():
    signals = _by_name(slopsquat.evaluate_signals(
        "something", {"info": {"name": 42}}, "PyPI"))
    assert signals["name_collision"]["state"] == "unknown"


# --------------------------------------------------------------- determinism

def test_signal_output_is_deterministic():
    meta = _npm_meta(
        name="Reqeusts",
        maintainers=[{"name": "alice"}, {"name": "bob"}],
        downloads={"last_month": 42},
        versions={
            "0.9": {"_npmUser": {"name": "alice"},
                    "dist": {"attestations": {"url": "https://example.invalid"}}},
            "1.0": {"_npmUser": {"name": "bob"}},
        },
        time_map={"0.9": old_timestamp(800), "1.0": old_timestamp(5)},
        **{"dist-tags": {"latest": "1.0"}},
    )
    first = slopsquat.evaluate_signals("Reqeusts", meta, "npm")
    second = slopsquat.evaluate_signals("Reqeusts", meta, "npm")
    assert first == second
    assert slopsquat.evaluate("Reqeusts", meta, "npm") == slopsquat.evaluate("Reqeusts", meta, "npm")


# ---------------------------------------------------------------- cache miss

def test_cache_miss_yields_unknown_not_false():
    signals = _by_name(slopsquat.evaluate_signals("obscure-pkg", None))
    for name in METADATA_SIGNALS | {"name_collision"}:
        assert signals[name]["state"] == "unknown", (
            f"{name} must be unknown without registry metadata, not false/negative: "
            f"{signals[name]}")


# ------------------------------------------------------------------- bounds

def test_observations_are_bounded():
    long_name = "y" * 10000
    signals = slopsquat.evaluate_signals(long_name, {"name": "x" * 10000}, "npm")
    assert signals
    lengths = [len(signal["observation"]) for signal in signals]
    # Literal, not MAX_SIGNAL_OBSERVATION: a constant change must fail here.
    assert max(lengths) <= 240
    assert max(lengths) == 240, "the long observation should be clipped exactly to the bound"
    findings = [f for f in slopsquat.evaluate(long_name, {"name": "x" * 10000}, "npm")
                if f["type"] == "slopsquatting" and "signals" in f]
    assert findings
    assert len(findings[0]["detail"]) <= 600


def test_registry_dates_are_capped():
    # Literal bound (MAX_DATE_ENTRIES is 10000): more releases than the cap
    # must yield exactly the cap, so changing the constant fails here too.
    releases = {f"1.{index}": [{"upload_time": old_timestamp(100 + index)}]
                for index in range(10005)}
    assert len(slopsquat.registry_dates({"releases": releases}, "PyPI")) == 10000


def _many_versions(signed_index: int) -> dict:
    versions = {}
    for index in range(2001):
        if index == signed_index:
            versions[f"1.0.{index}"] = {
                "dist": {"attestations": {"url": "https://example.invalid"}}}
        else:
            versions[f"0.0.{index}"] = {}
    return versions


def test_version_scan_includes_the_last_version_inside_the_bound():
    # MAX_VERSION_SCAN is 2000: index 1999 is scanned, so the signed version
    # is seen and -- latest being unsigned -- the removed-attestation signal fires.
    meta = {"name": "capped-pkg", "versions": _many_versions(1999),
            "dist-tags": {"latest": "0.0.0"}}
    signals = _by_name(slopsquat.evaluate_signals("capped-pkg", meta, "npm"))
    assert signals["provenance"]["state"] == "positive"


def test_version_scan_excludes_the_first_version_past_the_bound():
    # Index 2000 is past the bound: if the cap is removed or raised, the
    # signed version is seen and the signal flips to positive.
    meta = {"name": "capped-pkg", "versions": _many_versions(2000),
            "dist-tags": {"latest": "0.0.0"}}
    signals = _by_name(slopsquat.evaluate_signals("capped-pkg", meta, "npm"))
    assert signals["provenance"]["state"] == "unknown"


# ------------------------------------------------------- malformed metadata

@pytest.mark.parametrize("ecosystem,meta", [
    ("PyPI", {"info": "nope"}),
    ("PyPI", {"releases": {"1.0": "nope"}}),
    ("PyPI", {"releases": {"1.0": [{"upload_time": 123}]}}),
    ("npm", {"time": "nope", "versions": "nope"}),
    ("npm", {"maintainers": "nope", "downloads": "nope", "dist-tags": "nope"}),
    ("npm", {"author": 5}),
    ("npm", {"time": {"1.0": 5}, "versions": {"1.0": {}}}),
    ("npm", {"versions": {"1.0": {"_npmUser": 5}}}),
    ("npm", {"versions": {"1.0": {"dist": {"attestations": "x"}}}}),
    ("npm", {"downloads": -5}),
    ("npm", {"downloads": {"last_month": "x"}}),
    ("rust", {"crate": "nope"}),
    ("rust", {"versions": ["nope"]}),
    ("rust", {"versions": [{"created_at": 123}]}),
])
def test_malformed_metadata_never_crashes_and_is_unknown(ecosystem, meta):
    signals = slopsquat.evaluate_signals("pkg", meta, ecosystem)
    assert [signal["name"] for signal in signals] == SIGNAL_ORDER
    assert all(signal["state"] in {"positive", "negative", "unknown"} for signal in signals)
    for signal in signals:
        if signal["name"] in METADATA_SIGNALS | {"name_collision"}:
            assert signal["state"] == "unknown", f"{signal} should be unknown, not a false negative"
    # The finding-level entry point must not crash either.
    assert isinstance(slopsquat.evaluate("pkg", meta, ecosystem), list)


@pytest.mark.parametrize("ecosystem,meta", [
    ("PyPI", {"info": {"name": 42}}),
    ("PyPI", {"info": {"author": 42}}),
    ("npm", {"maintainers": "nope"}),
    ("npm", {"downloads": "nope"}),
    ("npm", {"dist-tags": "nope"}),
    ("npm", {"dist-tags": {"latest": 5}}),
    ("npm", {"author": 5}),
    ("npm", {"time": {"1.0": 5}}),
    ("npm", {"versions": {"1.0": {"_npmUser": 5}}}),
    ("npm", {"versions": {"1.0": {"dist": {"attestations": "x"}}}}),
    ("npm", {"downloads": -5}),
    ("npm", {"downloads": {"last_month": "x"}}),
    ("rust", {"crate": "nope"}),
    ("rust", {"crate": {"downloads": -1}}),
    ("rust", {"versions": [{"created_at": 42}]}),
])
def test_malformed_new_registry_fields_are_rejected_by_cache(tmp_path, ecosystem, meta):
    """The cached entry is unusable (fail closed), not silently 'no signals'."""
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, ecosystem, {
        "pkg@1.0": make_entry("pkg", "1.0", registry_meta=meta),
    })
    entry, reason = cache.lookup("pkg", "1.0", ecosystem=ecosystem, cache_dir=cache_dir)
    assert entry is None and reason


# ------------------------------------------------------------------ findings

def _signal_findings(name: str, meta: dict, ecosystem: str = "PyPI") -> list[dict]:
    return [finding for finding in slopsquat.evaluate(name, meta, ecosystem=ecosystem)
            if finding["type"] == "slopsquatting" and "signals" in finding]


def _positive_names(finding: dict) -> set:
    return {signal["name"] for signal in finding["signals"] if signal["state"] == "positive"}


def test_metadata_finding_lists_every_signal():
    findings = slopsquat.evaluate("fresh-pkg", _pypi_meta(releases=_releases(5)))
    slops = [finding for finding in findings if finding["type"] == "slopsquatting"]
    assert len(slops) == 1
    assert [signal["name"] for signal in slops[0]["signals"]] == SIGNAL_ORDER
    assert any(signal["state"] == "positive" for signal in slops[0]["signals"])


def test_single_metadata_signal_finding_is_medium():
    """One weak metadata signal (low downloads) is MEDIUM, not a HIGH gate failure."""
    meta = _pypi_meta(releases=_releases(800),
                      info={"name": "obscure-pkg", "author": "Someone"}, downloads=5)
    findings = _signal_findings("obscure-pkg", meta)
    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert _positive_names(findings[0]) == {"downloads"}


def test_two_metadata_signals_finding_is_high():
    releases = {"0.1": [{"upload_time": old_timestamp(4000)}]}
    releases.update({f"2.{index}": [{"upload_time": old_timestamp(80 - index * 2)}]
                     for index in range(5)})
    meta = _pypi_meta(releases=releases,
                      info={"name": "two-signal", "author": "Someone"}, downloads=5)
    findings = _signal_findings("two-signal", meta)
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert _positive_names(findings[0]) == {"release_cadence", "downloads"}


def test_name_distance_signal_alone_is_high():
    findings = _signal_findings(
        "reqeusts", _pypi_meta(releases=_releases(800),
                              info={"name": "reqeusts", "author": "Someone"}))
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert _positive_names(findings[0]) == {"name_distance"}


def test_name_collision_signal_alone_is_high():
    findings = _signal_findings("React", {"name": "React"}, ecosystem="npm")
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert _positive_names(findings[0]) == {"name_collision"}


def test_stale_package_still_emits_supply_chain_finding():
    findings = slopsquat.evaluate("old-pkg", _pypi_meta(releases=_releases(800)))
    assert any(finding["type"] == "supply chain" and finding["id"] == "STALE"
               for finding in findings)


def test_signals_reach_the_envelope():
    signals = [{"name": "downloads", "state": "positive", "observation": "5"}]
    findings = schema.to_findings([{
        "name": "x", "version": "1.0",
        "findings": [{"type": "slopsquatting", "detail": "d", "signals": signals}],
    }])
    assert findings[0]["signals"] == signals
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["category"] == "slopsquatting"


def test_medium_severity_hint_reaches_the_envelope():
    findings = schema.to_findings([{
        "name": "x", "version": "1.0",
        "findings": [{"type": "slopsquatting", "severity": "medium", "detail": "d",
                      "signals": [{"name": "downloads", "state": "positive",
                                   "observation": "5"}]}],
    }])
    assert findings[0]["severity"] == "MEDIUM"
    assert findings[0]["category"] == "slopsquatting"


# --------------------------------------------------------------- end to end

def _scan_json(tmp_path: Path, requirements: str, entries: dict,
               *extra: str, subdir: str = "proj") -> tuple[int, dict]:
    project = tmp_path / subdir
    project.mkdir()
    (project / "requirements.txt").write_text(requirements)
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", entries)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["scan", str(project), "--cache-dir", str(cache_dir), "--json",
                         *extra])
    return code, json.loads(out.getvalue())


def test_not_found_short_circuits_metadata_and_remains_strongest(tmp_path):
    # Metadata that would otherwise fire age + cadence signals.
    meta = _pypi_meta(releases=_releases(5, 4, 3, 2, 1), info={"name": "ghost"})
    code, report = _scan_json(tmp_path, "ghost==1.0\n", {
        "ghost@1.0": make_entry("ghost", "1.0", registry_status="not_found",
                                registry_meta=meta),
    })
    slops = [finding for finding in report["findings"] if finding["category"] == "slopsquatting"]
    assert len(slops) == 1
    assert slops[0]["severity"] == "HIGH"
    assert [signal["name"] for signal in slops[0]["signals"]] == ["registry_status"]
    assert code == 1


def test_one_weak_metadata_signal_is_medium_not_high(tmp_path):
    """A lone low-weight signal stays visible as MEDIUM instead of a HIGH gate failure."""
    meta = _pypi_meta(releases=_releases(800), info={"name": "obscure-pkg", "author": "Someone"},
                      downloads=5)
    entries = {
        "obscure-pkg@1.0": make_entry("obscure-pkg", "1.0", registry_meta=meta),
    }
    code, report = _scan_json(tmp_path, "obscure-pkg==1.0\n", entries, subdir="high-gate")
    slops = [finding for finding in report["findings"] if finding["category"] == "slopsquatting"]
    assert len(slops) == 1
    assert slops[0]["severity"] == "MEDIUM"
    positive = [signal["name"] for signal in slops[0]["signals"] if signal["state"] == "positive"]
    assert positive == ["downloads"]
    assert code == 0, "MEDIUM must not fail the default HIGH gate"

    code_medium, _report = _scan_json(tmp_path, "obscure-pkg==1.0\n", entries,
                                      "--gate", "MEDIUM", subdir="medium-gate")
    assert code_medium == 1, "MEDIUM still participates in the gate when asked"


def test_jsonschema_shape_is_not_high_end_to_end(tmp_path):
    code, report = _scan_json(tmp_path, "jsonschema==4.26.0\n", {
        "jsonschema@4.26.0": make_entry("jsonschema", "4.26.0",
                                       registry_meta=_jsonschema_like_meta()),
    })
    assert [finding for finding in report["findings"] if finding["severity"] == "HIGH"] == []
    assert code == 0


def test_no_slopsquat_finding_for_a_popular_package(tmp_path):
    meta = _pypi_meta(releases=_releases(800, 700),
                      info={"name": "requests", "author": "Kenneth Reitz", "classifiers": []})
    code, report = _scan_json(tmp_path, "requests==2.31.0\n", {
        "requests@2.31.0": make_entry("requests", "2.31.0", registry_meta=meta),
    })
    assert [finding for finding in report["findings"]
            if finding["category"] == "slopsquatting"] == []
    assert code == 0


def test_scan_slopsquat_signals_are_in_the_json_report(tmp_path):
    meta = _pypi_meta(releases=_releases(5), info={"name": "fresh-pkg", "author": "A"})
    _code, report = _scan_json(tmp_path, "fresh-pkg==1.0\n", {
        "fresh-pkg@1.0": make_entry("fresh-pkg", "1.0", registry_meta=meta),
    })
    slops = [finding for finding in report["findings"] if finding["category"] == "slopsquatting"]
    assert slops and "signals" in slops[0]
    assert any(signal["name"] == "package_age" and signal["state"] == "positive"
               for signal in slops[0]["signals"])


def test_scan_library_entry_point_unchanged_for_cache_miss(tmp_path):
    """No cache entry is still a coverage gap, never a slopsquat guess."""
    result = scan.scan_one_package("never-refreshed", "1.0", cache_dir=tmp_path / "cache")
    assert [finding["type"] for finding in result["findings"]] == ["coverage-gap"]
