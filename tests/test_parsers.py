"""Parser regressions: VS-06 (encoding/truncation), VS-07 (requirements grammar), VS-13 (dedupe), VS-24 (report guard)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from vsac import parsers

requires_tomllib = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="stdlib tomllib is Python 3.11+"
)


def _req(tmp_path: Path, text: str, name: str = "requirements.txt") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------- VS-06

def test_vs06_non_utf8_requirements_is_parse_error(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes("caf\xe9==1.0\n".encode("latin-1"))
    with pytest.raises(parsers.ParseError, match="UTF-8"):
        parsers.parse_requirements(path)


def test_vs06_utf8_bom_keeps_first_dependency(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"\xef\xbb\xbfrequests==2.31.0\nflask==2.0\n")
    assert parsers.parse_requirements(path) == [("requests", "2.31.0"), ("flask", "2.0")]


def test_vs06_non_utf8_package_lock_is_parse_error(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "package-lock.json").write_bytes(b'{"packages": {"node_modules/a": {"version": "\xff"}}}')
    with pytest.raises(parsers.ParseError, match="UTF-8"):
        parsers.parse_npm_project(project)


def test_vs06_truncated_package_lock_is_parse_error(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "package-lock.json").write_text('{"packages": {"node_modules/a": {"version": "1.0.0"')
    with pytest.raises(parsers.ParseError, match="package-lock.json"):
        parsers.parse_npm_project(project)


@requires_tomllib
def test_vs06_truncated_cargo_lock_is_parse_error(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "Cargo.lock").write_text('[[package]]\nname = "serde"\nversion = "1.0.0"\n[[package')
    with pytest.raises(parsers.ParseError, match="Cargo.lock"):
        parsers.parse_rust_project(project)


def test_vs06_missing_requirements_is_parse_error(tmp_path):
    with pytest.raises(parsers.ParseError, match="not found"):
        parsers.parse_requirements(tmp_path / "nope.txt")


# ---------------------------------------------------------------- VS-07

def test_vs07_option_lines_never_become_packages(tmp_path):
    (tmp_path / "other.txt").write_text("pytest==8.0.0\n")
    path = _req(tmp_path, (
        "-r other.txt\n"
        "--index-url https://example.invalid/simple\n"
        "--hash=sha256:deadbeef\n"
        "flask==2.0\n"
    ))
    packages = parsers.parse_requirements(path)
    names = [name for name, _ in packages]
    assert names == ["pytest", "flask"]


def test_vs07_range_is_not_a_pin(tmp_path):
    path = _req(tmp_path, "flask>=2.0\nrequests==2.31.0\npytest===8.0.0\n")
    assert parsers.parse_requirements(path) == [
        ("flask", None), ("requests", "2.31.0"), ("pytest", "8.0.0"),
    ]


def test_vs07_unicode_name_is_not_truncated(tmp_path):
    path = _req(tmp_path, "café==1.0\n")
    assert parsers.parse_requirements(path) == [("café", "1.0")]


def test_vs07_markers_comments_extras(tmp_path):
    path = _req(tmp_path, (
        "requests[security]==2.31.0 ; python_version >= '3.8'\n"
        "flask==2.0  # pinned for the test\n"
    ))
    assert parsers.parse_requirements(path) == [("requests", "2.31.0"), ("flask", "2.0")]


def test_vs07_recursive_r_and_cycle_detection(tmp_path):
    (tmp_path / "b.txt").write_text("-r a.txt\n")
    a = _req(tmp_path, "-r b.txt\n", name="a.txt")
    with pytest.raises(parsers.ParseError, match="Recursive"):
        parsers.parse_requirements(a)


def test_vs07_editable_and_url_egg_names(tmp_path):
    path = _req(tmp_path, (
        "-e git+https://example.invalid/x.git#egg=my-editable\n"
        "https://example.invalid/pkg.whl#egg=wheelpkg\n"
        "https://example.invalid/other.whl\n"
    ))
    assert parsers.parse_requirements(path) == [("my-editable", None), ("wheelpkg", None)]


def test_vs07_wildcard_pin_is_a_range(tmp_path):
    path = _req(tmp_path, "django==4.2.*\n")
    assert parsers.parse_requirements(path) == [("django", None)]


def test_vs07_continuation_line_hash_stripped(tmp_path):
    path = _req(tmp_path, "requests==2.31.0 \\\n    --hash=sha256:deadbeef\n")
    assert parsers.parse_requirements(path) == [("requests", "2.31.0")]


# ---------------------------------------------------------------- VS-08 (parser-level)

def test_vs08_npm_parser_accepts_lockfile_path(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "package-lock.json").write_text(json.dumps({
        "packages": {"": {}, "node_modules/lodash": {"version": "4.17.21"}},
    }))
    assert parsers.parse_npm_project(project / "package-lock.json") == [("lodash", "4.17.21")]


@requires_tomllib
def test_vs08_rust_parser_accepts_lockfile_path(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "Cargo.lock").write_text(
        '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
    )
    assert parsers.parse_rust_project(project / "Cargo.lock") == [("serde", "1.0.0")]


# ---------------------------------------------------------------- VS-13

def test_vs13_dedupe_exact_pairs_only():
    packages = [("requests", "2.31.0"), ("requests", "2.31.0"),
                ("requests", "2.0.0"), ("flask", None), ("flask", None)]
    assert parsers.dedupe_packages(packages) == [
        ("requests", "2.31.0"), ("requests", "2.0.0"), ("flask", None),
    ]


# ---------------------------------------------------------------- VS-24

def test_vs24_separator_comment_is_not_a_generated_report(tmp_path):
    path = _req(tmp_path, "# " + "-" * 40 + "\nrequests==2.31.0\n")
    assert parsers.parse_requirements(path) == [("requests", "2.31.0")]


def test_vs24_bare_separator_line_is_still_rejected(tmp_path):
    path = _req(tmp_path, "-" * 40 + "\nrequests==2.31.0\n")
    with pytest.raises(parsers.ParseError, match="generated report"):
        parsers.parse_requirements(path)


def test_vs24_report_signature_still_rejected(tmp_path):
    path = _req(tmp_path, "XBOM — SECURITY SCAN\nrequests==2.31.0\n")
    with pytest.raises(parsers.ParseError, match="generated report"):
        parsers.parse_requirements(path)


# ---------------------------------------------------------------- VS-24 follow-up

def test_vs24_magic_phrase_in_comment_is_not_a_report(tmp_path):
    path = _req(tmp_path, "# scanning 42 packages (CVE, supply chain, slopsquatting)...\nrequests==2.31.0\n")
    assert parsers.parse_requirements(path) == [("requests", "2.31.0")]


# ---------------------------------------------------------------- VS-25

def test_vs25_vcs_and_path_lines_do_not_mint_fake_packages(tmp_path):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "foo-1.0-py3-none-any.whl").write_bytes(b"")
    path = _req(tmp_path, (
        "git+https://example.invalid\n"
        "git+https://example.invalid/repo.git#egg=realname\n"
        "git+https://example.invalid/repo.git\n"
        "dist/foo-1.0-py3-none-any.whl\n"
        "https://example.invalid/bar-2.0-py3-none-any.whl\n"
    ))
    packages, notes = parsers.parse_requirements_with_notes(path)
    assert packages == [("realname", None), ("repo", None), ("foo", "1.0"), ("bar", "2.0")]
    assert not any(name.startswith(("git+", "dist")) for name, _ in packages)
    assert any("VCS requirement" in n for n in notes)


# ---------------------------------------------------------------- VS-26

def test_vs26_editable_local_project_is_named(tmp_path):
    project = tmp_path / "localproj"
    project.mkdir()
    (project / "pyproject.toml").write_text(
        '[project]\nname = "Local-Proj"\nversion = "1.2.3"\n'
    )
    req = _req(tmp_path, "-e ./localproj\n")
    packages, notes = parsers.parse_requirements_with_notes(req)
    if parsers._load_toml_module() is None:
        # Python 3.10 without tomli: must be an explicit note, never silence.
        assert packages == []
        assert any("TOML parser" in n for n in notes)
    else:
        assert packages == [("local-proj", "1.2.3")]
        assert notes == []


def test_vs26_editable_pyproject_without_toml_parser_is_noted(tmp_path, monkeypatch):
    project = tmp_path / "localproj"
    project.mkdir()
    (project / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "1"\n')
    req = _req(tmp_path, "-e ./localproj\n")
    monkeypatch.setattr(parsers, "_load_toml_module", lambda: None)
    packages, notes = parsers.parse_requirements_with_notes(req)
    assert packages == []
    assert any("no TOML parser" in n for n in notes)


def test_vs26_editable_without_identity_is_noted_not_dropped(tmp_path):
    (tmp_path / "empty").mkdir()
    req = _req(tmp_path, "-e ./empty\n")
    packages, notes = parsers.parse_requirements_with_notes(req)
    assert packages == []
    assert any("editable local project" in n for n in notes)


# ---------------------------------------------------------------- VS-27

def test_vs27_spaces_around_operator_still_pin(tmp_path):
    path = _req(tmp_path, "flask == 2.0\nrequests == 2.31.0 ; python_version >= '3.8'\nwerkzeug >= 2.0\n")
    assert parsers.parse_requirements(path) == [
        ("flask", "2.0"), ("requests", "2.31.0"), ("werkzeug", None),
    ]


# ---------------------------------------------------------------- VS-24b

def test_vs24b_inline_comment_magic_phrase_is_not_a_report(tmp_path):
    path = _req(tmp_path, "requests==2.31.0  # scanning is fun\n")
    assert parsers.parse_requirements(path) == [("requests", "2.31.0")]


def test_vs24b_url_fragment_magic_phrase_is_not_a_report(tmp_path):
    path = _req(tmp_path, "https://example.invalid/pkg.whl#egg=scanning is fun\n")
    assert parsers.parse_requirements(path) == [("scanning", None)]


# ---------------------------------------------------------------- VS-29

def test_vs29_bare_vcs_schemes_do_not_mint_scheme_packages(tmp_path):
    path = _req(tmp_path, (
        "git://github.com/psf/requests.git\n"
        "ssh://git@github.com/psf/urllib3.git#egg=urllib3-ssh\n"
        "svn://example.invalid\n"
    ))
    packages, notes = parsers.parse_requirements_with_notes(path)
    names = [name for name, _ in packages]
    assert names == ["requests", "urllib3-ssh"]
    assert not {"git", "ssh", "svn"} & set(names)
    assert any("VCS requirement" in n for n in notes)


# ---------------------------------------------------------------- R9

def test_r9_editable_bare_vcs_resolves_repo_basename(tmp_path):
    path = _req(tmp_path, (
        "-e git://host/repo.git\n"
        "-e ssh://host\n"
        "-e git://host/other.git#egg=custom-name\n"
    ))
    packages, notes = parsers.parse_requirements_with_notes(path)
    assert packages == [("repo", None), ("custom-name", None)]
    assert not {"git", "ssh"} & {name for name, _ in packages}
    assert any("could not be named" in n for n in notes)


# ---------------------------------------------------------------- installed-version resolution

def test_resolve_installed_version_uses_real_environment():
    assert parsers.resolve_installed_version("pytest"), "pytest is installed in the test environment"
    assert parsers.resolve_installed_version("definitely-not-a-real-package-xyz") is None
