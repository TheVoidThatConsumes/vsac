"""License-compliance regressions (VS-I6): cache-only SPDX normalization,
classification against the project license, and the `vsac licenses` CLI.

All registry metadata here is mocked through the real cache (the same
documents `vsac refresh` writes), so these tests cover the cache-validation
boundary too -- not just the pure normalizer.
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import jsonschema
import pytest

from vsac import cache, cli, licenses, schema
from tests.support import make_entry, write_cache

FIXTURES = Path(__file__).parent / "fixtures"
ENVELOPE_SCHEMA = json.loads((FIXTURES / "finding-envelope.schema.json").read_text())
CATEGORIES = {c["slug"] for c in json.loads((FIXTURES / "categories.json").read_text())["categories"]}


# ---------------------------------------------------------------- helpers

def _project(tmp_path: Path, requirements: str, pyproject: str | None = None) -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text(requirements)
    if pyproject is not None:
        (project / "pyproject.toml").write_text(pyproject)
    return project


def _run(project: Path, cache_dir: Path, *extra: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["licenses", str(project), "--cache-dir", str(cache_dir), *extra])
    return code, out.getvalue()


def _json(project: Path, cache_dir: Path, *extra: str) -> tuple[int, dict]:
    code, out = _run(project, cache_dir, "--json", *extra)
    return code, json.loads(out)


def _pypi_meta(license_value=None, classifiers=None, **info_extra) -> dict:
    info = {"version": "2.0.0", **info_extra}
    if license_value is not None:
        info["license"] = license_value
    if classifiers is not None:
        info["classifiers"] = classifiers
    return {"info": info}


def _pypi_cache(cache_dir: Path, name: str = "requests", version: str = "2.31.0",
                meta: dict | None = None) -> None:
    write_cache(cache_dir, "PyPI", {
        f"{name}@{version}": make_entry(name, version, registry_meta=meta),
    })


def _npm_project(tmp_path: Path, packages: dict[str, str]) -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "package-lock.json").write_text(json.dumps({
        "packages": {"": {}, **{f"node_modules/{name}": {"version": version}
                                for name, version in packages.items()}},
    }))
    return project


def _npm_cache(cache_dir: Path, name: str, version: str, manifest: dict) -> None:
    write_cache(cache_dir, "npm", {
        f"{name}@{version}": make_entry(name, version, registry_meta={
            "versions": {version: manifest},
        }),
    })


def _rust_project(tmp_path: Path) -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "Cargo.lock").write_text('[[package]]\nname = "serde"\nversion = "1.0.0"\n')
    return project


def _rust_cache(cache_dir: Path) -> None:
    write_cache(cache_dir, "rust", {
        "serde@1.0.0": make_entry("serde", "1.0.0", registry_meta={
            "versions": [{"num": "1.0.0", "license": "MIT OR Apache-2.0"}],
        }),
    })


# ---------------------------------------------------------------- normalization

@pytest.mark.parametrize("raw,expected", [
    ("MIT", "MIT"),
    ("MIT License", "MIT"),
    ("Apache Software License", "Apache-2.0"),
    ("BSD License", "BSD-3-Clause"),
    ("BSD-2-Clause", "BSD-2-Clause"),
    ("ISC License", "ISC"),
    ("GPLv3", "GPL-3.0-only"),
    ("GPL-3.0-or-later", "GPL-3.0-or-later"),
    ("GNU General Public License v3 or later (GPLv3+)", "GPL-3.0-or-later"),
    ("GNU Lesser General Public License v3 (LGPLv3)", "LGPL-3.0-only"),
    ("Mozilla Public License 2.0 (MPL 2.0)", "MPL-2.0"),
    ("MIT OR Apache-2.0", "MIT OR Apache-2.0"),
    ("MIT AND GPL-3.0-only", "MIT AND GPL-3.0-only"),
    ("Apache-2.0 WITH LLVM-exception", "Apache-2.0"),
    ("MIT/Apache-2.0", "MIT OR Apache-2.0"),
    ("CC-BY-4.0", "CC-BY-4.0"),  # plausible SPDX id preserved, not forced to Unknown
])
def test_normalize_known_spellings(raw, expected):
    assert licenses.normalize_license(raw)["expression"] == expected


@pytest.mark.parametrize("raw", [None, "", "   ", 42, [], {}, "UNKNOWN", "See license in LICENSE"])
def test_missing_or_unusable_metadata_is_unknown(raw):
    info = licenses.normalize_license(raw)
    assert info["expression"] == "Unknown"
    assert info["ids"] == []


def test_npm_license_list_is_multiple_and_conservative():
    info = licenses.normalize_license(["MIT", "Apache-2.0"])
    assert info["expression"].startswith("Multiple")
    assert info["ids"] == ["MIT", "Apache-2.0"]
    # No operator: treated as AND, so a copyleft member makes the set copyleft.
    mixed = licenses.normalize_license(["MIT", "GPL-3.0-only"])
    assert licenses.classify(mixed, licenses.project_license("MIT")) == "conflict"


def test_old_npm_license_object_is_read():
    info = licenses.normalize_license({"type": "MIT", "url": "https://x"})
    assert info["ids"] == ["MIT"]


def test_pypi_classifier_fallback_and_deprecated_names():
    meta = _pypi_meta(None, [
        "License :: OSI Approved :: Apache Software License",
        "License :: OSI Approved :: BSD License",
        "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
        "License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)",
        "License :: OSI Approved :: MIT License",
    ])
    ids = licenses.license_from_registry(meta, "PyPI", "1.0")["ids"]
    assert ids == ["Apache-2.0", "BSD-3-Clause", "GPL-3.0-only", "LGPL-3.0-only", "MIT"]


def test_pasted_license_text_falls_back_to_classifier():
    long_text = "Permission is hereby granted, free of charge, to any person... " * 20
    meta = _pypi_meta(long_text, ["License :: OSI Approved :: MIT License"])
    assert licenses.license_from_registry(meta, "PyPI", "1.0")["ids"] == ["MIT"]


@pytest.mark.parametrize("meta", [
    {"info": {"license": 42, "classifiers": "nope"}},
    {"info": "not-an-object"},
    {"versions": "not-an-object"},
    None,
])
def test_malformed_metadata_never_crashes(meta):
    info = licenses.license_from_registry(meta, "PyPI", "1.0")
    assert info["expression"] == "Unknown"
    assert info["ids"] == []


# ---------------------------------------------------------------- classification

def test_permissive_license_is_allowed(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta("MIT"))
    code, report = _json(project, cache_dir)
    assert code == 0
    assert report["findings"] == []


def test_copyleft_conflict_is_medium_and_gated(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n",
                       pyproject='[project]\nname = "p"\nlicense = "MIT"\n')
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta("GPL-3.0-only"))

    code, report = _json(project, cache_dir)
    finding = report["findings"][0]
    assert finding["category"] == "license-conflict"
    assert finding["severity"] == "MEDIUM"
    assert finding["license"] == "GPL-3.0-only"
    assert finding["project_license"] == "MIT"
    assert code == 0, "default --gate HIGH does not block a MEDIUM"

    assert _json(project, cache_dir, "--gate", "MEDIUM")[0] == 1
    assert _json(project, cache_dir, "--gate", "CRITICAL")[0] == 0


def test_weak_copyleft_is_review_not_conflict(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta("LGPL-2.1-only"))
    _code, report = _json(project, cache_dir)
    finding = report["findings"][0]
    assert finding["category"] == "license-conflict"
    assert finding["severity"] == "LOW"
    assert "review" in finding["title"].lower()


def test_copyleft_with_unknown_project_license_is_review_not_conflict(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")  # no pyproject/README
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta("AGPL-3.0-only"))
    _code, report = _json(project, cache_dir)
    assert report["findings"][0]["severity"] == "LOW"
    assert report["findings"][0]["project_license"] == "Unknown"


@pytest.mark.parametrize("declared,expected_severity", [
    ("MIT OR Apache-2.0", None),        # an allowed branch is a valid choice
    ("GPL-3.0-only OR MIT", None),
    ("MIT AND GPL-3.0-only", "MEDIUM"),  # must comply with every branch
    ("(MIT OR Apache-2.0) AND BSD-3-Clause", None),
])
def test_expression_semantics(tmp_path, declared, expected_severity):
    project = _project(tmp_path, "requests==2.31.0\n",
                       pyproject='[project]\nname = "p"\nlicense = "MIT"\n')
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta(declared))
    _code, report = _json(project, cache_dir)
    if expected_severity is None:
        assert report["findings"] == []
    else:
        assert report["findings"][0]["severity"] == expected_severity


# ---------------------------------------------------------------- unknown metadata

@pytest.mark.parametrize("license_value", [None, "", "UNKNOWN", "   "])
def test_missing_license_metadata_is_info_lookup_error(tmp_path, license_value):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta(license_value))

    code, report = _json(project, cache_dir)
    finding = report["findings"][0]
    assert finding["category"] == "lookup-error"
    assert finding["severity"] == "INFO"
    assert finding.get("non_scored") is not True
    assert code == 0, "INFO does not pass the default HIGH gate, but is not silent"

    assert _json(project, cache_dir, "--gate", "INFO")[0] == 1


def test_registry_not_found_reports_unknown(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "requests@2.31.0": make_entry(registry_status="not_found"),
    })
    _code, report = _json(project, cache_dir)
    finding = report["findings"][0]
    assert finding["category"] == "lookup-error"
    assert "not found" in finding["description"]


def test_registry_fetch_failure_is_scored_lookup_error(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "requests@2.31.0": make_entry(registry_status="error"),
    })
    code, report = _json(project, cache_dir, "--gate", "MEDIUM")
    assert report["findings"][0]["category"] == "lookup-error"
    assert report["findings"][0].get("non_scored") is not True
    assert code == 1


# ---------------------------------------------------------------- npm / crates shapes

def test_npm_license_list_and_expression(tmp_path):
    project = _npm_project(tmp_path, {"lodash": "4.17.21"})
    cache_dir = tmp_path / "cache"
    _npm_cache(cache_dir, "lodash", "4.17.21", {"license": ["MIT", "Apache-2.0"]})
    code, report = _json(project, cache_dir)
    assert code == 0
    assert report["findings"] == []


def test_npm_old_license_object_is_allowed(tmp_path):
    project = _npm_project(tmp_path, {"lodash": "4.17.21"})
    cache_dir = tmp_path / "cache"
    _npm_cache(cache_dir, "lodash", "4.17.21", {"license": {"type": "MIT"}})
    code, report = _json(project, cache_dir)
    assert code == 0
    assert report["findings"] == []


def test_npm_list_with_copyleft_conflicts(tmp_path):
    project = _npm_project(tmp_path, {"lodash": "4.17.21"})
    cache_dir = tmp_path / "cache"
    _npm_cache(cache_dir, "lodash", "4.17.21", {"licenses": [{"type": "MIT"}, "GPL-3.0-only"]})
    _code, report = _json(project, cache_dir, "--project-license", "MIT")
    assert report["findings"][0]["category"] == "license-conflict"
    assert report["findings"][0]["severity"] == "MEDIUM"


def test_rust_registry_license_expression(tmp_path):
    project = _rust_project(tmp_path)
    cache_dir = tmp_path / "cache"
    _rust_cache(cache_dir)
    code, report = _json(project, cache_dir)
    assert code == 0
    assert report["findings"] == []


# ---------------------------------------------------------------- project license

def test_project_license_from_pyproject_string(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n",
                       pyproject='[project]\nname = "p"\nlicense = "MIT"\n')
    assert licenses.detect_project_license(project)["ids"] == ["MIT"]


def test_project_license_from_pyproject_table(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n",
                       pyproject='[project]\nname = "p"\nlicense = { text = "GPL-3.0-only" }\n')
    detected = licenses.detect_project_license(project)
    assert detected["ids"] == ["GPL-3.0-only"]
    assert detected["source"] == "pyproject.toml"


def test_project_license_from_package_json(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"license": "Apache-2.0"}))
    assert licenses.detect_project_license(tmp_path)["ids"] == ["Apache-2.0"]


def test_project_license_from_readme(tmp_path):
    (tmp_path / "README.md").write_text("# x\n\n## License\n\nMIT License\n")
    assert licenses.detect_project_license(tmp_path)["ids"] == ["MIT"]


def test_project_license_defaults_to_unknown(tmp_path):
    detected = licenses.detect_project_license(tmp_path)
    assert detected == {"expression": "Unknown", "ids": [], "source": "default"}


def test_project_license_flag_overrides_detection(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n",
                       pyproject='[project]\nname = "p"\nlicense = "MIT"\n')
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta("GPL-3.0-only"))

    assert _json(project, cache_dir)[1]["findings"][0]["severity"] == "MEDIUM"
    code, report = _json(project, cache_dir, "--project-license", "GPL-3.0-only")
    assert code == 0
    assert report["findings"] == []
    # AGPL is stricter than GPL: review, not a hard conflict.
    _pypi_cache(cache_dir, meta=_pypi_meta("AGPL-3.0-only"))
    _code, report = _json(project, cache_dir, "--project-license", "GPL-3.0-only")
    assert report["findings"][0]["severity"] == "LOW"


# ---------------------------------------------------------------- allow/deny

def test_allow_extends_the_default_allowlist(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n",
                       pyproject='[project]\nname = "p"\nlicense = "MIT"\n')
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta("GPL-3.0-only"))
    assert _json(project, cache_dir)[1]["findings"]
    code, report = _json(project, cache_dir, "--allow", "GPL-3.0-only")
    assert code == 0
    assert report["findings"] == []


def test_deny_wins_over_allow(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta("MIT"))
    assert _json(project, cache_dir)[1]["findings"] == []

    code, report = _json(project, cache_dir, "--deny", "MIT")
    assert report["findings"][0]["severity"] == "MEDIUM"
    assert code == 0  # MEDIUM is below the default HIGH gate

    _code, report = _json(project, cache_dir, "--allow", "MIT", "--deny", "MIT")
    assert report["findings"][0]["severity"] == "MEDIUM"


# ---------------------------------------------------------------- envelope / exit codes

def test_json_output_validates_against_suite_envelope(tmp_path):
    project = _project(tmp_path, "\n".join([
        "allowed-pkg==1.0",
        "conflict-pkg==1.0",
        "review-pkg==1.0",
        "unknown-pkg==1.0",
    ]) + "\n", pyproject='[project]\nname = "p"\nlicense = "MIT"\n')
    cache_dir = tmp_path / "cache"
    write_cache(cache_dir, "PyPI", {
        "allowed-pkg@1.0": make_entry("allowed-pkg", "1.0", registry_meta=_pypi_meta("MIT")),
        "conflict-pkg@1.0": make_entry("conflict-pkg", "1.0", registry_meta=_pypi_meta("GPL-3.0-only")),
        "review-pkg@1.0": make_entry("review-pkg", "1.0", registry_meta=_pypi_meta("LGPL-2.1-only")),
        "unknown-pkg@1.0": make_entry("unknown-pkg", "1.0", registry_meta={"info": {"version": "2.0"}}),
    })
    _code, report = _json(project, cache_dir)
    jsonschema.validate(instance=report, schema=ENVELOPE_SCHEMA)
    emitted = {f["category"] for f in report["findings"]}
    assert emitted == {"license-conflict", "lookup-error"}
    assert emitted <= CATEGORIES
    ids = [f["id"] for f in report["findings"]]
    assert len(ids) == len(set(ids))
    assert all(i.startswith("VS-LIC-") for i in ids)
    summary = report["summary"]
    assert summary["total"] == len(report["findings"])
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert summary[severity] == sum(1 for f in report["findings"] if f["severity"] == severity)


def test_coverage_gap_fails_closed(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    code, report = _json(project, tmp_path / "empty-cache")
    assert code == 1
    assert report["findings"][0]["category"] == "coverage-gap"
    assert report["findings"][0]["non_scored"] is True


def test_invalid_cache_entry_fails_closed(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"
    _pypi_cache(cache_dir, meta=_pypi_meta(42))  # license is not a string
    code, report = _json(project, cache_dir, "--gate", "CRITICAL")
    finding = report["findings"][0]
    assert code == 1
    assert finding["category"] == "lookup-error"
    assert finding["non_scored"] is True


def test_usage_error_exits_2(tmp_path):
    code, _out = _run(tmp_path / "does-not-exist", tmp_path / "cache")
    assert code == 2


def test_schema_maps_license_findings():
    findings = schema.to_findings([{
        "name": "x", "version": "1.0",
        "findings": [{
            "type": "license", "id": "CONFLICT", "severity": "medium",
            "license": "GPL-3.0-only", "project_license": "MIT", "detail": "d",
        }],
    }])
    assert findings[0]["category"] == "license-conflict"
    assert findings[0]["severity"] == "MEDIUM"
    assert findings[0]["id"].startswith("VS-LIC-")
    assert findings[0]["license"] == "GPL-3.0-only"
    assert findings[0]["project_license"] == "MIT"


# ---------------------------------------------------------------- review fixes

@pytest.mark.parametrize("raw", [
    "GPL-3.0 or later",
    "GPLv3 or later",
    "GNU General Public License v3 or later",
])
def test_word_form_or_later_keeps_copyleft(raw):
    """'X or later' must fold to -or-later, not parse as 'X OR later'."""
    info = licenses.normalize_license(raw)
    assert info["ids"] == ["GPL-3.0-or-later"]
    assert licenses.classify(info, licenses.project_license("MIT")) == "conflict"


def test_agpl_word_form_or_later_keeps_copyleft():
    info = licenses.normalize_license("AGPL-3.0 or later")
    assert info["ids"] == ["AGPL-3.0-or-later"]
    assert licenses.classify(info, licenses.project_license("MIT")) == "conflict"


@pytest.mark.parametrize("raw", [
    "MIT AND Foo Bar License",
    "MIT AND (GPL-2.0-only OR Foo Bar)",
])
def test_unparseable_operand_is_unknown_never_dropped(raw):
    """Dropping an unparseable AND operand used to launder the whole string."""
    info = licenses.normalize_license(raw)
    assert "Unknown" in info["ids"]
    assert licenses.classify(info, licenses.project_license("MIT")) != "allowed"


def test_bounded_metadata_truncation_is_conservative():
    """The 33rd entry could be GPL: a bound hit must not read as all-MIT."""
    info = licenses.normalize_license(["MIT"] * 32 + ["GPL-3.0-only"])
    assert info["truncated"] is True
    assert "Unknown" in info["ids"]
    assert licenses.classify(info, licenses.project_license("MIT")) == "unknown"


def test_npm_license_list_tail_beyond_bound_is_not_dropped(tmp_path):
    project = _npm_project(tmp_path, {"lodash": "4.17.21"})
    cache_dir = tmp_path / "cache"
    _npm_cache(cache_dir, "lodash", "4.17.21",
               {"license": ["MIT"] * 32 + ["GPL-3.0-only"]})
    _code, report = _json(project, cache_dir, "--project-license", "MIT")
    # Unknown, not silently allowed -- and never the discarded GPL tail.
    assert report["findings"][0]["severity"] == "INFO"


def test_rust_missing_version_is_unknown_not_another_versions_license():
    meta = {"versions": [{"num": "0.9", "license": "MIT"},
                         {"num": "1.0", "license": "GPL-3.0-only"}]}
    assert licenses.license_from_registry(meta, "rust", "9.9.9")["expression"] == "Unknown"
    assert licenses.license_from_registry(meta, "rust", "1.0")["expression"] == "GPL-3.0-only"


def test_npm_missing_version_is_unknown_not_top_level_license():
    meta = {"versions": {"2.0": {"license": "GPL-3.0-only"}}, "license": "MIT"}
    assert licenses.license_from_registry(meta, "npm", "1.0")["expression"] == "Unknown"
    assert licenses.license_from_registry(meta, "npm", "2.0")["expression"] == "GPL-3.0-only"


def test_deny_matches_family_prefix():
    info = licenses.normalize_license("GPL-3.0-only")
    project = licenses.project_license("GPL-3.0-only")
    assert licenses.classify(info, project) == "allowed"
    assert licenses.classify(info, project, deny=frozenset({"GPL"})) == "conflict"
    # A concrete entry is exact after CLI normalization (GPL-3.0 ->
    # GPL-3.0-only), not a family prefix.
    assert licenses.classify(
        info, project, deny=frozenset(licenses.parse_spdx_list("GPL-3.0"))) == "conflict"
    assert licenses.classify(info, project, deny=frozenset({"GPL-2.0"})) == "allowed"


@pytest.mark.parametrize("raw", ["N/A", "n/a", "NA", "NOASSERTION", "NoAssertion", "none"])
def test_explicit_non_answers_are_unknown(raw):
    info = licenses.normalize_license(raw)
    assert info["expression"] == "Unknown"
    assert info["ids"] == []


def test_mpl_2_is_allowlisted_by_default_but_other_mpl_is_review():
    """Docs and behavior agree: MPL-2.0 is allowed; MPL-1.1 is weak-copyleft review."""
    project = licenses.project_license("MIT")
    assert licenses.classify(licenses.normalize_license("MPL-2.0"), project) == "allowed"
    assert licenses.classify(licenses.normalize_license("MPL-1.1"), project) == "review"


def test_pipe_and_slash_both_mean_or():
    assert licenses.normalize_license("MIT | GPL-3.0-only")["expression"] == "MIT OR GPL-3.0-only"
    assert licenses.normalize_license("MIT/GPL-3.0-only")["expression"] == "MIT OR GPL-3.0-only"
    assert licenses.normalize_license("MIT, GPL-3.0-only")["expression"] == "MIT AND GPL-3.0-only"


def test_word_separator_does_not_leak_previous_part():
    """Regression: the and/or branch must reset its buffer between parts."""
    info = licenses.normalize_license("MIT License and GPL-2.0-only")
    assert info["expression"] == "MIT AND GPL-2.0-only"
    assert licenses.classify(info, licenses.project_license("MIT")) == "conflict"

    assert licenses.classify(licenses.normalize_license("MIT License and Apache-2.0"),
                             licenses.project_license("MIT")) == "allowed"

    info = licenses.normalize_license("GPL-2.0-only or MIT License")
    assert info["expression"] == "GPL-2.0-only OR MIT"
    assert licenses.classify(info, licenses.project_license("MIT")) == "allowed"

    info = licenses.normalize_license("MIT AND (Apache-2.0, BSD-3-Clause)")
    assert info["expression"] == "MIT AND (Apache-2.0 AND BSD-3-Clause)"


@pytest.mark.parametrize("field", ["license", "licenses"])
def test_package_json_license_truncation_is_unknown(tmp_path, field):
    """Regression: the truncation flag from _license_values must not be dropped."""
    (tmp_path / "package.json").write_text(
        json.dumps({field: ["MIT"] * 32 + ["GPL-3.0-only"]}))
    detected = licenses.detect_project_license(tmp_path)
    assert detected["expression"] == "Unknown"
    assert detected["ids"] == []


def test_allow_deny_family_root_semantics():
    project = licenses.project_license("MIT")
    # Family roots are kept as roots instead of aliasing to one member.
    assert licenses.parse_spdx_list("BSD") == ["BSD"]
    assert licenses.parse_spdx_list("mit") == ["MIT"]

    assert licenses.classify(licenses.normalize_license("BSD-2-Clause"), project,
                             deny=frozenset({"BSD"})) == "conflict"
    assert licenses.classify(licenses.normalize_license("MPL-1.1"), project,
                             deny=frozenset({"MPL"})) == "conflict"
    # A concrete id stays exact: --deny MIT does not deny MIT-0.
    assert licenses.classify(licenses.normalize_license("MIT-0"), project,
                             deny=frozenset({"MIT"})) == "review"
    # --allow follows the same family rule.
    assert licenses.classify(licenses.normalize_license("GPL-3.0-only"), project,
                             allow=licenses.DEFAULT_ALLOW | {"GPL"}) == "allowed"


@pytest.mark.parametrize("raw", ["N/A (see LICENSE)", "N/A,", "NOASSERTION.",
                                 "n/a (see license file)"])
def test_decorated_non_answers_are_unknown(raw):
    info = licenses.normalize_license(raw)
    assert info["expression"] == "Unknown"
    assert info["ids"] == []


def test_bare_family_or_later_is_not_a_version_guess():
    assert licenses.normalize_license("GPL or later")["ids"] == ["GPL"]
    assert licenses.normalize_license("AGPL or later")["ids"] == ["AGPL"]
    assert licenses.normalize_license("GNU General Public License or later")["ids"] == ["GPL"]
    # Versioned forms still fold to the exact id.
    assert licenses.normalize_license("GPL-3.0 or later")["ids"] == ["GPL-3.0-or-later"]
    # The family state stays copyleft.
    assert licenses.classify(licenses.normalize_license("GPL or later"),
                             licenses.project_license("MIT")) == "conflict"


def test_and_unknown_outranks_review():
    """Pins the AND ordering: swapping 'unknown' and 'review' must fail."""
    info = licenses.normalize_license("LGPL-2.1-only AND Unknown")
    assert set(info["ids"]) == {"LGPL-2.1-only", "Unknown"}
    assert licenses.classify(info, licenses.project_license("MIT")) == "unknown"


def test_and_non_answer_operand_is_unknown():
    info = licenses.normalize_license("LGPL-2.1-only AND N/A")
    assert licenses.classify(info, licenses.project_license("MIT")) == "unknown"


# ---------------------------------------------------------------- scan unchanged

def test_scan_behavior_is_unchanged_by_license_metadata(tmp_path):
    project = _project(tmp_path, "requests==2.31.0\n")
    cache_dir = tmp_path / "cache"

    def scan_json() -> tuple[int, dict]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["scan", str(project), "--cache-dir", str(cache_dir), "--json"])
        return code, json.loads(out.getvalue())

    _pypi_cache(cache_dir, meta=_pypi_meta("GPL-3.0-only", version="2.31.0"))
    code_with, report_with = scan_json()
    _pypi_cache(cache_dir, meta=_pypi_meta(None, version="2.31.0"))
    code_without, report_without = scan_json()

    assert code_with == code_without == 0
    assert report_with["findings"] == report_without["findings"] == [], \
        "license metadata must not leak into vsac scan"
    assert "license-conflict" not in {f["category"] for f in report_with["findings"]}
